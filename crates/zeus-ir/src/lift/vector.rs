use super::{mem_expr_ir, next_temp, parse_atom};
use crate::arm64::nzcv;
use crate::frame::Frame;
use crate::simd::{VectorCmpPred, VectorOp};
use crate::{Op, VarNode, ZirInsn};
use zeus_arch::decode::{Instruction, immediate, signed_immediate, split_operands};
use zeus_core::arch::Architecture;

fn lane_width(token: &str) -> Option<u8> {
    match token {
        "b" => Some(1),
        "h" => Some(2),
        "s" => Some(4),
        "d" => Some(8),
        "q" => Some(16),
        _ => None,
    }
}

fn arrangement(token: &str) -> Option<(u16, u8)> {
    let (count, lane) = token.split_at_checked(token.len().checked_sub(1)?)?;
    let count = count.parse::<u16>().ok()?;
    let bytes = lane_width(lane)?;
    let width = count.checked_mul(u16::from(bytes))?;
    matches!(width, 8 | 16).then_some((width, bytes))
}

fn vector_register(register: &str, width: u16) -> Option<VarNode> {
    let unqualified = register.split_once('.').map_or(register, |(name, _)| name);
    let index = unqualified.strip_prefix('v')?.parse::<u8>().ok()?;
    (index < 32).then(|| VarNode::reg(unqualified, width))
}

fn lane_operand(reg: &str) -> Option<(VarNode, u8, u8)> {
    let (_, shape) = reg.split_once('.')?;
    let (lane, index) = shape.split_once('[')?;
    let width = lane_width(lane)?;
    let index = index.strip_suffix(']')?.parse::<u8>().ok()?;
    (index < 16 / width).then_some((vector_register(reg, 16)?, index, width))
}

fn braced_lane_operand(reg: &str) -> Option<(VarNode, u8, u8)> {
    let compact: String = reg
        .chars()
        .filter(|c| !matches!(c, '{' | '}') && !c.is_ascii_whitespace())
        .collect();
    lane_operand(&compact)
}

fn sve_z_reg(token: &str) -> Option<(VarNode, u8)> {
    let clean = token
        .trim()
        .trim_start_matches('{')
        .trim_end_matches('}')
        .trim();
    let (base, shape) = clean.split_once('.')?;
    let idx = base.strip_prefix('z')?.parse::<u8>().ok()?;
    if idx >= 32 {
        return None;
    }
    let bytes = lane_width(shape)?;
    Some((VarNode::reg(format!("v{idx}"), 64), bytes))
}

fn sve_p_reg(token: &str) -> Option<(VarNode, Option<u8>, bool)> {
    let clean = token.trim();
    let (reg_part, zeroing) = if let Some(r) = clean.strip_suffix("/z") {
        (r, true)
    } else if let Some(r) = clean.strip_suffix("/m") {
        (r, false)
    } else {
        (clean, false)
    };
    let (base, shape) = reg_part
        .split_once('.')
        .map_or((reg_part, None), |(b, s)| (b, Some(s)));
    let idx = base.strip_prefix('p')?.parse::<u8>().ok()?;
    if idx >= 16 {
        return None;
    }
    let bytes = shape.and_then(lane_width);
    Some((VarNode::reg(format!("p{idx}"), 8), bytes, zeroing))
}

fn sve_pattern_code(pat: &str) -> u8 {
    let lower = pat.trim().to_ascii_lowercase();
    match lower.as_str() {
        "pow2" => 0,
        "vl1" => 1,
        "vl2" => 2,
        "vl3" => 3,
        "vl4" => 4,
        "vl5" => 5,
        "vl6" => 6,
        "vl7" => 7,
        "vl8" => 8,
        "vl16" => 9,
        "vl32" => 10,
        "vl64" => 11,
        "vl128" => 12,
        "vl256" => 13,
        "mul4" => 29,
        "mul3" => 30,
        "all" => 31,
        _ => immediate(&lower).map_or(31, |v| v as u8),
    }
}

fn sve_mem_expr(
    addr: u64,
    seq: &mut u64,
    operand: &str,
    data_target: Option<u64>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    if let Some(start) = operand.find('[')
        && let Some(end) = operand[start + 1..].find(']')
    {
        let inner = operand[start + 1..start + 1 + end].trim();
        let parts = split_operands(inner);
        if parts.len() == 3
            && parts[2].eq_ignore_ascii_case("mul vl")
            && let Some(imm) = signed_immediate(parts[1])
        {
            let base = parse_atom(Architecture::Arm64, parts[0]);
            let vl = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SveCnt {
                    bytes: 1,
                    pattern: 31,
                    mul: 1,
                }),
                output: Some(vl.clone()),
                inputs: vec![],
                note: None,
            });
            let scaled = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(scaled.clone()),
                inputs: vec![vl, VarNode::constant(imm as u64, 8)],
                note: None,
            });
            let eff = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(eff.clone()),
                inputs: vec![base, scaled],
                note: None,
            });
            return eff;
        }
    }
    mem_expr_ir(
        Architecture::Arm64,
        addr,
        seq,
        operand,
        data_target,
        frame,
        out,
    )
    .0
}

fn is_sve_instruction(mnemonic: &str, operands: &[&str]) -> bool {
    operands.iter().any(|op| {
        let t = op.trim().trim_start_matches('{').trim();
        (t.starts_with('z')
            && t[1..]
                .split(['.', '}'])
                .next()
                .is_some_and(|n| n.parse::<u8>().is_ok_and(|k| k < 32)))
            || (t.starts_with('p')
                && t[1..]
                    .split(['.', '/'])
                    .next()
                    .is_some_and(|n| n.parse::<u8>().is_ok_and(|k| k < 16)))
    }) || matches!(
        mnemonic,
        "ptrue"
            | "pfalse"
            | "whilelt"
            | "whilelo"
            | "whilele"
            | "whilels"
            | "cntb"
            | "cnth"
            | "cntw"
            | "cntd"
            | "incb"
            | "inch"
            | "incw"
            | "incd"
            | "decb"
            | "dech"
            | "decw"
            | "decd"
            | "rdvl"
            | "addvl"
            | "addpl"
            | "ptest"
    )
}

fn lift_sve(
    instruction: &Instruction,
    operands: &[&str],
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let mnem = instruction.mnemonic.as_str();
    let addr = instruction.address;

    // Predicate generators: ptrue / pfalse
    if mnem == "ptrue" && !operands.is_empty() {
        let Some((pd, Some(bytes), _)) = sve_p_reg(operands[0]) else {
            return false;
        };
        let pattern = operands.get(1).map_or(31, |p| sve_pattern_code(p));
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::PredicateTrue { bytes, pattern }),
            output: Some(pd),
            inputs: vec![],
            note: None,
        });
        return true;
    }
    if mnem == "pfalse" && !operands.is_empty() {
        let Some((pd, _, _)) = sve_p_reg(operands[0]) else {
            return false;
        };
        out.push(ZirInsn {
            address: addr,
            op: Op::Copy,
            output: Some(pd),
            inputs: vec![VarNode::constant(0, 8)],
            note: None,
        });
        return true;
    }
    if mnem == "ptest" && operands.len() >= 2 {
        let Some((pg, _, _)) = sve_p_reg(operands[0]) else {
            return false;
        };
        let Some((pn, _, _)) = sve_p_reg(operands[1]) else {
            return false;
        };
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::MaskAnd),
            output: Some(nzcv()),
            inputs: vec![pg, pn],
            note: Some("sve_flags".into()),
        });
        return true;
    }
    if matches!(mnem, "whilelt" | "whilelo" | "whilele" | "whilels") && operands.len() >= 3 {
        let Some((pd, Some(bytes), _)) = sve_p_reg(operands[0]) else {
            return false;
        };
        let rn = parse_atom(Architecture::Arm64, operands[1]);
        let rm = parse_atom(Architecture::Arm64, operands[2]);
        let signed = matches!(mnem, "whilelt" | "whilele");
        let inclusive = matches!(mnem, "whilele" | "whilels");
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::WhileLt {
                bytes,
                signed,
                inclusive,
            }),
            output: Some(pd),
            inputs: vec![rn, rm],
            note: Some("sve_flags".into()),
        });
        return true;
    }

    // SVE element/vector-length counting & scalar pointer increments
    if let Some(elem_bytes) = match mnem {
        "cntb" | "incb" | "decb" => Some(1u8),
        "cnth" | "inch" | "dech" => Some(2u8),
        "cntw" | "incw" | "decw" => Some(4u8),
        "cntd" | "incd" | "decd" => Some(8u8),
        _ => None,
    } && !operands.is_empty()
    {
        let dst = parse_atom(Architecture::Arm64, operands[0]);
        let mut pattern = 31u8;
        let mut mul = 1u8;
        for &tok in &operands[1..] {
            if let Some(rest) = tok.to_ascii_lowercase().strip_prefix("mul") {
                mul = immediate(rest.trim()).unwrap_or(1).clamp(1, 16) as u8;
            } else {
                pattern = sve_pattern_code(tok);
            }
        }
        if mnem.starts_with("cnt") {
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SveCnt {
                    bytes: elem_bytes,
                    pattern,
                    mul,
                }),
                output: Some(dst),
                inputs: vec![],
                note: None,
            });
        } else {
            let cnt = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SveCnt {
                    bytes: elem_bytes,
                    pattern,
                    mul,
                }),
                output: Some(cnt.clone()),
                inputs: vec![],
                note: None,
            });
            let op = if mnem.starts_with("inc") {
                Op::Add
            } else {
                Op::Sub
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![dst, cnt],
                note: None,
            });
        }
        return true;
    }
    if matches!(mnem, "rdvl" | "addvl" | "addpl") && operands.len() >= 2 {
        let dst = parse_atom(Architecture::Arm64, operands[0]);
        let (src, imm_tok) = if operands.len() >= 3 {
            (
                Some(parse_atom(Architecture::Arm64, operands[1])),
                operands[2],
            )
        } else {
            (None, operands[1])
        };
        let Some(imm) = signed_immediate(imm_tok) else {
            return false;
        };
        let vl = next_temp(addr, seq, dst.size);
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::SveCnt {
                bytes: 1,
                pattern: 31,
                mul: 1,
            }),
            output: Some(vl.clone()),
            inputs: vec![],
            note: None,
        });
        let delta = if mnem == "addpl" {
            let pbytes = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(pbytes.clone()),
                inputs: vec![vl, VarNode::constant(3, dst.size)],
                note: None,
            });
            pbytes
        } else {
            vl
        };
        let scaled = next_temp(addr, seq, dst.size);
        out.push(ZirInsn {
            address: addr,
            op: Op::Mul,
            output: Some(scaled.clone()),
            inputs: vec![delta, VarNode::constant(imm as u64, dst.size)],
            note: None,
        });
        if let Some(src) = src {
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(dst),
                inputs: vec![src, scaled],
                note: None,
            });
        } else {
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![scaled],
                note: None,
            });
        }
        return true;
    }

    // SVE contiguous predicated loads / stores / broadcast loads
    if let Some((bytes, signed_ext, broadcast)) = match mnem {
        "ld1b" => Some((1u8, false, false)),
        "ld1sb" => Some((1u8, true, false)),
        "ld1h" => Some((2u8, false, false)),
        "ld1sh" => Some((2u8, true, false)),
        "ld1w" => Some((4u8, false, false)),
        "ld1sw" => Some((4u8, true, false)),
        "ld1d" => Some((8u8, false, false)),
        "ld1rb" => Some((1u8, false, true)),
        "ld1rh" => Some((2u8, false, true)),
        "ld1rw" => Some((4u8, false, true)),
        "ld1rd" => Some((8u8, false, true)),
        _ => None,
    } && operands.len() >= 3
    {
        let Some((zt, lane_bytes)) = sve_z_reg(operands[0]) else {
            return false;
        };
        let Some((pg, _, zeroing)) = sve_p_reg(operands[1]) else {
            return false;
        };
        let pointer = sve_mem_expr(addr, seq, operands[2], instruction.data_target, frame, out);
        if broadcast {
            let loaded = next_temp(addr, seq, u16::from(bytes));
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![pointer],
                note: None,
            });
            let splat = next_temp(addr, seq, 64);
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::Splat(lane_bytes)),
                output: Some(splat.clone()),
                inputs: vec![loaded],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SelectMask {
                    bytes: lane_bytes,
                    zeroing,
                }),
                output: Some(zt.clone()),
                inputs: vec![pg, splat, zt],
                note: None,
            });
        } else {
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::MaskedLoad {
                    bytes,
                    zeroing,
                    signed_ext,
                }),
                output: Some(zt.clone()),
                inputs: vec![pg, pointer, zt],
                note: None,
            });
        }
        return true;
    }

    if let Some(bytes) = match mnem {
        "st1b" => Some(1u8),
        "st1h" => Some(2u8),
        "st1w" => Some(4u8),
        "st1d" => Some(8u8),
        _ => None,
    } && operands.len() >= 3
    {
        let Some((zt, _)) = sve_z_reg(operands[0]) else {
            return false;
        };
        let Some((pg, _, _)) = sve_p_reg(operands[1]) else {
            return false;
        };
        let pointer = sve_mem_expr(addr, seq, operands[2], instruction.data_target, frame, out);
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::MaskedStore { bytes }),
            output: None,
            inputs: vec![pg, pointer, zt],
            note: None,
        });
        return true;
    }

    // Unpredicated register spills / fills for Z and P registers (`ldr`/`str z0, [sp, #...]`)
    if matches!(mnem, "ldr" | "str") && operands.len() >= 2 {
        let reg = if let Some((z, _)) = sve_z_reg(operands[0]) {
            Some(z)
        } else if let Some((p, _, _)) = sve_p_reg(operands[0]) {
            Some(p)
        } else if operands[0].starts_with('z')
            && operands[0][1..].parse::<u8>().is_ok_and(|idx| idx < 32)
        {
            Some(VarNode::reg(format!("v{}", &operands[0][1..]), 64))
        } else {
            None
        };
        if let Some(reg) = reg {
            let pointer = sve_mem_expr(addr, seq, operands[1], instruction.data_target, frame, out);
            if mnem == "ldr" {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(reg),
                    inputs: vec![pointer],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![pointer, reg],
                    note: None,
                });
            }
            return true;
        }
    }

    // Reductions: uaddv / saddv / addv / faddv dD, pG, zN.T
    if matches!(mnem, "uaddv" | "saddv" | "addv" | "faddv") && operands.len() >= 3 {
        let dst = parse_atom(Architecture::Arm64, operands[0]);
        let Some((pg, _, _)) = sve_p_reg(operands[1]) else {
            return false;
        };
        let Some((zn, bytes)) = sve_z_reg(operands[2]) else {
            return false;
        };
        let op = if mnem == "faddv" {
            VectorOp::ReduceFAdd { bytes }
        } else {
            VectorOp::ReduceAdd {
                bytes,
                signed: mnem == "saddv",
            }
        };
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(op),
            output: Some(dst),
            inputs: vec![pg, zn],
            note: None,
        });
        return true;
    }

    // SVE2 crypto / bitwise 3-arg & rotate-xor
    if mnem == "eor3" && operands.len() >= 4 {
        if let (Some((zd, _)), Some((zn, _)), Some((zm, _)), Some((zk, _))) = (
            sve_z_reg(operands[0]),
            sve_z_reg(operands[1]),
            sve_z_reg(operands[2]),
            sve_z_reg(operands[3]),
        ) {
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::Eor3),
                output: Some(zd),
                inputs: vec![zn, zm, zk],
                note: None,
            });
            return true;
        }
        return false;
    }
    if mnem == "xar" && operands.len() >= 4 {
        if let (Some((zd, bytes)), Some((zn, _)), Some((zm, _)), Some(rot)) = (
            sve_z_reg(operands[0]),
            sve_z_reg(operands[1]),
            sve_z_reg(operands[2]),
            immediate(operands[3]),
        ) {
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::Xar {
                    bytes,
                    rot: rot as u8,
                }),
                output: Some(zd),
                inputs: vec![zn, zm],
                note: None,
            });
            return true;
        }
        return false;
    }

    // Predicate logical ops: and/ands/orr/eor/bic/not pD.b, pG/z, pN.b, pM.b
    if matches!(mnem, "and" | "ands" | "orr" | "eor" | "bic" | "not")
        && let Some((pd, _, _)) = sve_p_reg(operands[0])
    {
        let note = mnem.ends_with('s').then(|| "sve_flags".to_owned());
        if mnem == "not" && operands.len() >= 3 {
            let Some((pg, _, _)) = sve_p_reg(operands[1]) else {
                return false;
            };
            let Some((pn, _, _)) = sve_p_reg(operands[2]) else {
                return false;
            };
            let inv = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::MaskNot),
                output: Some(inv.clone()),
                inputs: vec![pn],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::MaskAnd),
                output: Some(pd),
                inputs: vec![pg, inv],
                note,
            });
            return true;
        }
        if operands.len() >= 4 {
            let Some((pg, _, _)) = sve_p_reg(operands[1]) else {
                return false;
            };
            let Some((pn, _, _)) = sve_p_reg(operands[2]) else {
                return false;
            };
            let Some((pm, _, _)) = sve_p_reg(operands[3]) else {
                return false;
            };
            let mop = match mnem {
                "and" | "ands" => VectorOp::MaskAnd,
                "orr" => VectorOp::MaskOr,
                "eor" => VectorOp::MaskXor,
                "bic" => VectorOp::MaskAndNot,
                _ => return false,
            };
            let raw = next_temp(addr, seq, 8);
            let inputs = if mop == VectorOp::MaskAndNot {
                vec![pm, pn]
            } else {
                vec![pn, pm]
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(mop),
                output: Some(raw.clone()),
                inputs,
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::MaskAnd),
                output: Some(pd),
                inputs: vec![pg, raw],
                note,
            });
            return true;
        }
    }

    // SVE comparisons: cmpeq/cmpne/cmplt/cmple/cmpgt/cmpge/cmplo/cmphs/fcmeq/... pD.T, pG/z, zN.T, zM.T/#imm
    if let Some((is_fp, pred)) = match mnem {
        "cmpeq" => Some((false, VectorCmpPred::Eq)),
        "cmpne" => Some((false, VectorCmpPred::Ne)),
        "cmplt" => Some((false, VectorCmpPred::Lt)),
        "cmple" => Some((false, VectorCmpPred::Le)),
        "cmpgt" => Some((false, VectorCmpPred::Gt)),
        "cmpge" => Some((false, VectorCmpPred::Ge)),
        "cmplo" => Some((false, VectorCmpPred::ULt)),
        "cmpls" => Some((false, VectorCmpPred::ULe)),
        "cmphi" => Some((false, VectorCmpPred::UGt)),
        "cmphs" => Some((false, VectorCmpPred::UGe)),
        "fcmeq" => Some((true, VectorCmpPred::Eq)),
        "fcmne" => Some((true, VectorCmpPred::Ne)),
        "fcmlt" => Some((true, VectorCmpPred::Lt)),
        "fcmle" => Some((true, VectorCmpPred::Le)),
        "fcmgt" => Some((true, VectorCmpPred::Gt)),
        "fcmge" => Some((true, VectorCmpPred::Ge)),
        _ => None,
    } && operands.len() >= 4
    {
        let Some((pd, Some(bytes), _)) = sve_p_reg(operands[0]) else {
            return false;
        };
        let Some((pg, _, _)) = sve_p_reg(operands[1]) else {
            return false;
        };
        let Some((zn, _)) = sve_z_reg(operands[2]) else {
            return false;
        };
        let zm = if let Some((z, _)) = sve_z_reg(operands[3]) {
            z
        } else {
            let imm_node = parse_atom(Architecture::Arm64, operands[3]);
            let splatted = next_temp(addr, seq, 64);
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::Splat(bytes)),
                output: Some(splatted.clone()),
                inputs: vec![imm_node],
                note: None,
            });
            splatted
        };
        let cmp = next_temp(addr, seq, 8);
        let cmp_op = if is_fp {
            VectorOp::MaskCmpFloat { bytes, pred }
        } else {
            VectorOp::MaskCmpInt { bytes, pred }
        };
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(cmp_op),
            output: Some(cmp.clone()),
            inputs: vec![zn, zm],
            note: None,
        });
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::MaskAnd),
            output: Some(pd),
            inputs: vec![pg, cmp],
            note: Some("sve_flags".into()),
        });
        return true;
    }

    // Z-register operations (mov, dup, movprfx, sel, predicated & unpredicated ALU/FMA)
    let Some((zd, bytes)) = sve_z_reg(operands.first().copied().unwrap_or("")) else {
        return false;
    };

    if matches!(mnem, "dup" | "mov") && operands.len() == 2 {
        if let Some((zn, _)) = sve_z_reg(operands[1]) {
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(zd),
                inputs: vec![zn],
                note: None,
            });
            return true;
        }
        let mut src = parse_atom(Architecture::Arm64, operands[1]);
        src.size = u16::from(bytes);
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(VectorOp::Splat(bytes)),
            output: Some(zd),
            inputs: vec![src],
            note: None,
        });
        return true;
    }
    if mnem == "movprfx" {
        if operands.len() == 2
            && let Some((zn, _)) = sve_z_reg(operands[1])
        {
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(zd),
                inputs: vec![zn],
                note: None,
            });
            return true;
        }
        if operands.len() >= 3
            && let (Some((pg, _, zeroing)), Some((zn, _))) =
                (sve_p_reg(operands[1]), sve_z_reg(operands[2]))
        {
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SelectMask { bytes, zeroing }),
                output: Some(zd.clone()),
                inputs: if zeroing {
                    vec![pg, zn]
                } else {
                    vec![pg, zn, zd]
                },
                note: None,
            });
            return true;
        }
    }
    if matches!(mnem, "sel" | "mov") && operands.len() >= 3 {
        if mnem == "sel"
            && operands.len() >= 4
            && let (Some((pg, _, _)), Some((zn, _)), Some((zm, _))) = (
                sve_p_reg(operands[1]),
                sve_z_reg(operands[2]),
                sve_z_reg(operands[3]),
            )
        {
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SelectMask {
                    bytes,
                    zeroing: false,
                }),
                output: Some(zd),
                inputs: vec![pg, zn, zm],
                note: None,
            });
            return true;
        }
        if mnem == "mov"
            && let Some((pg, _, zeroing)) = sve_p_reg(operands[1])
        {
            let rhs = if let Some((zn, _)) = sve_z_reg(operands[2]) {
                zn
            } else {
                let mut src = parse_atom(Architecture::Arm64, operands[2]);
                src.size = u16::from(bytes);
                let splat = next_temp(addr, seq, 64);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Vector(VectorOp::Splat(bytes)),
                    output: Some(splat.clone()),
                    inputs: vec![src],
                    note: None,
                });
                splat
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SelectMask { bytes, zeroing }),
                output: Some(zd.clone()),
                inputs: if zeroing {
                    vec![pg, rhs]
                } else {
                    vec![pg, rhs, zd]
                },
                note: None,
            });
            return true;
        }
    }

    let sve_binop = |m: &str| -> Option<VectorOp> {
        Some(match m {
            "add" => VectorOp::Add(bytes),
            "sub" => VectorOp::Subtract(bytes),
            "mul" => VectorOp::Multiply(bytes),
            "and" => VectorOp::And,
            "orr" => VectorOp::Or,
            "eor" => VectorOp::Xor,
            "bic" => VectorOp::AndNot,
            "lsl" => VectorOp::Shl(bytes),
            "lsr" => VectorOp::LShr(bytes),
            "asr" => VectorOp::AShr(bytes),
            "smin" => VectorOp::SMin(bytes),
            "smax" => VectorOp::SMax(bytes),
            "umin" => VectorOp::UMin(bytes),
            "umax" => VectorOp::UMax(bytes),
            "fadd" => VectorOp::FAdd(bytes),
            "fsub" => VectorOp::FSub(bytes),
            "fmul" => VectorOp::FMul(bytes),
            "fdiv" => VectorOp::FDiv(bytes),
            "fmin" | "fminnm" => VectorOp::FMin(bytes),
            "fmax" | "fmaxnm" => VectorOp::FMax(bytes),
            _ => return None,
        })
    };

    // Predicated 4-operand: `op zD.T, pG/(m|z), zN.T, zM.T|#imm` (also `subr`!)
    if operands.len() >= 4
        && let Some((pg, _, zeroing)) = sve_p_reg(operands[1])
        && let Some((zn, _)) = sve_z_reg(operands[2])
    {
        if matches!(mnem, "fmla" | "fmls" | "mla" | "mls")
            && let Some((zm, _)) = sve_z_reg(operands[3])
        {
            let res = next_temp(addr, seq, 64);
            if matches!(mnem, "fmla" | "fmls") {
                let op = if mnem == "fmla" {
                    VectorOp::FMAdd(bytes)
                } else {
                    VectorOp::FMSub(bytes)
                };
                // zD = zN * zM (+/-) zD -> FMAdd/FMSub computes a*b +/- c
                let neg_d = if mnem == "fmls" {
                    let t = next_temp(addr, seq, 64);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Vector(VectorOp::Neg(bytes)),
                        output: Some(t.clone()),
                        inputs: vec![zd.clone()],
                        note: None,
                    });
                    t
                } else {
                    zd.clone()
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Vector(if mnem == "fmls" {
                        VectorOp::FNMAdd(bytes)
                    } else {
                        op
                    }),
                    output: Some(res.clone()),
                    inputs: vec![zn, zm, if mnem == "fmls" { zd.clone() } else { neg_d }],
                    note: None,
                });
            } else {
                let prod = next_temp(addr, seq, 64);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Vector(VectorOp::Multiply(bytes)),
                    output: Some(prod.clone()),
                    inputs: vec![zn, zm],
                    note: None,
                });
                let acc_op = if mnem == "mla" {
                    VectorOp::Add(bytes)
                } else {
                    VectorOp::Subtract(bytes)
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Vector(acc_op),
                    output: Some(res.clone()),
                    inputs: vec![zd.clone(), prod],
                    note: None,
                });
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SelectMask { bytes, zeroing }),
                output: Some(zd.clone()),
                inputs: if zeroing {
                    vec![pg, res]
                } else {
                    vec![pg, res, zd]
                },
                note: None,
            });
            return true;
        }
        let op_info = if mnem == "subr" {
            Some((VectorOp::Subtract(bytes), true))
        } else {
            sve_binop(mnem).map(|op| (op, false))
        };
        if let Some((vop, swap)) = op_info {
            let rhs = if let Some((zm, _)) = sve_z_reg(operands[3]) {
                zm
            } else if let Some(imm) =
                immediate(operands[3]).or_else(|| signed_immediate(operands[3]).map(|v| v as u64))
            {
                let splat = next_temp(addr, seq, 64);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Vector(VectorOp::Splat(bytes)),
                    output: Some(splat.clone()),
                    inputs: vec![VarNode::constant(imm, u16::from(bytes))],
                    note: None,
                });
                splat
            } else {
                return false;
            };
            let raw = next_temp(addr, seq, 64);
            let inputs = if swap || vop == VectorOp::AndNot {
                vec![rhs, zn]
            } else {
                vec![zn, rhs]
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(vop),
                output: Some(raw.clone()),
                inputs,
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(VectorOp::SelectMask { bytes, zeroing }),
                output: Some(zd.clone()),
                inputs: if zeroing {
                    vec![pg, raw]
                } else {
                    vec![pg, raw, zd]
                },
                note: None,
            });
            return true;
        }
    }

    // Unpredicated 3-operand SVE ALU: `op zD.T, zN.T, zM.T`
    if operands.len() >= 3
        && let (Some((zn, _)), Some((zm, _)), Some(vop)) = (
            sve_z_reg(operands[1]),
            sve_z_reg(operands[2]),
            sve_binop(mnem),
        )
    {
        out.push(ZirInsn {
            address: addr,
            op: Op::Vector(vop),
            output: Some(zd),
            inputs: vec![zn, zm],
            note: None,
        });
        return true;
    }

    false
}

pub(super) fn arm(
    instruction: &Instruction,
    operands: &[&str],
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> Option<bool> {
    let mnemonic = &instruction.mnemonic;
    if is_sve_instruction(mnemonic, operands) {
        return Some(lift_sve(instruction, operands, frame, seq, out));
    }

    let (name, shape) = mnemonic
        .split_once('.')
        .map_or((mnemonic.as_str(), None), |(n, s)| (n, Some(s)));
    let first = *operands.first()?;
    let second = *operands.get(1)?;
    let operand_shape = first
        .split_once('.')
        .and_then(|(_, shape)| arrangement(shape));
    let shape = operand_shape.or_else(|| shape.and_then(arrangement));
    let address = instruction.address;
    let mut emit = |op, destination, inputs| {
        out.push(ZirInsn {
            address,
            op,
            output: Some(destination),
            inputs,
            note: None,
        });
        Some(true)
    };

    if name == "st1"
        && matches!(operands.len(), 2 | 3)
        && let Some((src_vec, lane, bytes)) = braced_lane_operand(first)
    {
        let elem = next_temp(address, seq, u16::from(bytes));
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Extract { lane, bytes }),
            output: Some(elem.clone()),
            inputs: vec![src_vec],
            note: None,
        });
        let (ptr, _) = mem_expr_ir(
            Architecture::Arm64,
            address,
            seq,
            second,
            instruction.data_target,
            frame,
            out,
        );
        out.push(ZirInsn {
            address,
            op: Op::Store,
            output: None,
            inputs: vec![ptr, elem],
            note: None,
        });
        if let Some(post) = operands.get(2)
            && let Some(base_name) = second
                .trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
                .map(str::trim)
            && !base_name.contains(',')
        {
            let base = parse_atom(Architecture::Arm64, base_name);
            let mut step = parse_atom(Architecture::Arm64, post);
            step.size = base.size;
            out.push(ZirInsn {
                address,
                op: Op::Add,
                output: Some(base.clone()),
                inputs: vec![base, step],
                note: None,
            });
        }
        return Some(true);
    }

    if let Some((destination, lane, bytes)) = lane_operand(first)
        && matches!(name, "ins" | "mov")
    {
        if let Some((source, src_lane, src_bytes)) = lane_operand(second) {
            let tmp = next_temp(address, seq, u16::from(src_bytes));
            emit(
                Op::Vector(VectorOp::Extract {
                    lane: src_lane,
                    bytes: src_bytes,
                }),
                tmp.clone(),
                vec![source],
            );
            return emit(
                Op::Vector(VectorOp::Insert { lane, bytes }),
                destination.clone(),
                vec![destination, tmp],
            );
        }
        let mut value = parse_atom(Architecture::Arm64, second);
        value.size = u16::from(bytes);
        return emit(
            Op::Vector(VectorOp::Insert { lane, bytes }),
            destination.clone(),
            vec![destination, value],
        );
    }
    if let Some((source, lane, bytes)) = lane_operand(second) {
        if matches!(name, "umov" | "mov") && (first.starts_with('w') || first.starts_with('x')) {
            return emit(
                Op::Vector(VectorOp::Extract { lane, bytes }),
                parse_atom(Architecture::Arm64, first),
                vec![source],
            );
        }
        if name == "dup" && shape.is_none() {
            let dst = parse_atom(Architecture::Arm64, first);
            if matches!(dst.size, 1 | 2 | 4 | 8) {
                return emit(
                    Op::Vector(VectorOp::Extract { lane, bytes }),
                    dst,
                    vec![source],
                );
            }
        }
        if name != "dup" {
            return Some(false);
        }
    }
    if shape.is_none()
        && matches!(name, "movi" | "mvni")
        && let Some(idx_str) = first.strip_prefix('d')
        && idx_str.parse::<u8>().is_ok_and(|n| n < 32)
        && let Some(mut value) =
            immediate(second).or_else(|| signed_immediate(second).map(|n| n as u64))
    {
        if name == "mvni" {
            value = !value;
        }
        let dst = parse_atom(Architecture::Arm64, first);
        return emit(
            Op::Vector(VectorOp::Splat(1)),
            dst,
            vec![VarNode::constant(value & 0xff, 1)],
        );
    }
    let Some((width, bytes)) = shape else {
        return matches!(name, "movi" | "mvni" | "dup" | "ins" | "umov" | "smov").then_some(false);
    };
    let Some(destination) = vector_register(first, width) else {
        return Some(false);
    };
    if matches!(name, "movi" | "mvni") {
        let Some(mut value) =
            immediate(second).or_else(|| signed_immediate(second).map(|n| n as u64))
        else {
            return Some(false);
        };
        if let Some(modifier) = operands.get(2) {
            let Some((shift, amount)) = modifier.split_once(char::is_whitespace) else {
                return Some(false);
            };
            let Some(amount) = immediate(amount).filter(|&n| n < u64::from(bytes) * 8) else {
                return Some(false);
            };
            value <<= amount;
            match shift {
                "lsl" => {}
                "msl" => value |= (1 << amount) - 1,
                _ => return Some(false),
            }
        }
        if name == "mvni" {
            value = !value;
        }
        return emit(
            Op::Vector(VectorOp::Splat(bytes)),
            destination,
            vec![VarNode::constant(value, u16::from(bytes))],
        );
    }
    if name == "dup" {
        let source = if let Some((src_vec, lane, src_bytes)) = lane_operand(second) {
            let extracted = next_temp(address, seq, u16::from(src_bytes));
            emit(
                Op::Vector(VectorOp::Extract {
                    lane,
                    bytes: src_bytes,
                }),
                extracted.clone(),
                vec![src_vec],
            );
            extracted
        } else {
            let mut s = parse_atom(Architecture::Arm64, second);
            s.size = u16::from(bytes);
            s
        };
        return emit(
            Op::Vector(VectorOp::Splat(bytes)),
            destination,
            vec![source],
        );
    }
    if matches!(name, "ushll" | "ushll2" | "uxtl" | "uxtl2") {
        let Some((src_width, in_bytes)) = second
            .split_once('.')
            .and_then(|(_, s)| arrangement(s))
            .filter(|&(_, b)| matches!(b, 1 | 2 | 4) && b * 2 == bytes)
        else {
            return Some(false);
        };
        let Some(src_vec) = vector_register(second, src_width.max(16)) else {
            return Some(false);
        };
        let shift = if matches!(name, "uxtl" | "uxtl2") {
            Some(0)
        } else {
            operands.get(2).and_then(|op2| immediate(op2))
        };
        let Some(shift) = shift else {
            return Some(false);
        };
        let widen_op = if name.ends_with('2') {
            VectorOp::WidenZeroHigh(in_bytes)
        } else {
            VectorOp::WidenZeroLow(in_bytes)
        };
        if shift == 0 {
            return emit(Op::Vector(widen_op), destination, vec![src_vec]);
        }
        let widened = next_temp(address, seq, width);
        emit(Op::Vector(widen_op), widened.clone(), vec![src_vec]);
        let splat = next_temp(address, seq, width);
        emit(
            Op::Vector(VectorOp::Splat(bytes)),
            splat.clone(),
            vec![VarNode::constant(shift, u16::from(bytes))],
        );
        return emit(
            Op::Vector(VectorOp::Shl(bytes)),
            destination,
            vec![widened, splat],
        );
    }
    let lhs = vector_register(second, width);
    let op2 = *operands.get(2)?;
    if name == "tbl" && width == 16 && bytes == 1 {
        let table_tok = second
            .trim()
            .trim_start_matches('{')
            .trim_end_matches('}')
            .trim();
        if !table_tok.contains(',')
            && let (Some(table), Some(idx_vec)) =
                (vector_register(table_tok, 16), vector_register(op2, 16))
        {
            return emit(
                Op::Vector(VectorOp::TableLookup),
                destination,
                vec![table, idx_vec],
            );
        }
        return Some(false);
    }
    if matches!(name, "ushr" | "sshr" | "shl")
        && let Some(lhs) = lhs.clone()
    {
        let shift_op = match name {
            "ushr" => VectorOp::LShr(bytes),
            "sshr" => VectorOp::AShr(bytes),
            _ => VectorOp::Shl(bytes),
        };
        if let Some(imm) = immediate(op2) {
            let splat = next_temp(address, seq, width);
            emit(
                Op::Vector(VectorOp::Splat(bytes)),
                splat.clone(),
                vec![VarNode::constant(imm, u16::from(bytes))],
            );
            return emit(Op::Vector(shift_op), destination, vec![lhs, splat]);
        }
        if let Some(rhs) = vector_register(op2, width) {
            return emit(Op::Vector(shift_op), destination, vec![lhs, rhs]);
        }
        return Some(false);
    }
    if matches!(name, "cmeq" | "cmgt" | "cmhs")
        && let Some(lhs) = lhs.clone()
    {
        let cmp_op = match name {
            "cmeq" => VectorOp::Equal(bytes),
            "cmgt" => VectorOp::SignedGreater(bytes),
            _ => VectorOp::UnsignedGreaterOrEqual(bytes),
        };
        if immediate(op2) == Some(0) && name != "cmhs" {
            let zero = next_temp(address, seq, width);
            emit(
                Op::Vector(VectorOp::Splat(bytes)),
                zero.clone(),
                vec![VarNode::constant(0, u16::from(bytes))],
            );
            return emit(Op::Vector(cmp_op), destination, vec![lhs, zero]);
        }
        if let Some(rhs) = vector_register(op2, width) {
            return emit(Op::Vector(cmp_op), destination, vec![lhs, rhs]);
        }
        return Some(false);
    }
    let rhs = vector_register(op2, width);
    if matches!(name, "bsl" | "bif" | "bit")
        && let (Some(lhs), Some(rhs)) = (lhs.clone(), rhs.clone())
    {
        let t1 = next_temp(address, seq, width);
        let t2 = next_temp(address, seq, width);
        match name {
            "bsl" => {
                // Vd = (Vd & Vn) | (~Vd & Vm)
                emit(
                    Op::Vector(VectorOp::And),
                    t1.clone(),
                    vec![destination.clone(), lhs],
                );
                emit(
                    Op::Vector(VectorOp::AndNot),
                    t2.clone(),
                    vec![destination.clone(), rhs],
                );
            }
            "bif" => {
                // Vd = (Vd & Vm) | (~Vm & Vn)
                emit(
                    Op::Vector(VectorOp::And),
                    t1.clone(),
                    vec![destination.clone(), rhs.clone()],
                );
                emit(Op::Vector(VectorOp::AndNot), t2.clone(), vec![rhs, lhs]);
            }
            _ => {
                // bit: Vd = (Vn & Vm) | (~Vm & Vd)
                emit(
                    Op::Vector(VectorOp::And),
                    t1.clone(),
                    vec![lhs, rhs.clone()],
                );
                emit(
                    Op::Vector(VectorOp::AndNot),
                    t2.clone(),
                    vec![rhs, destination.clone()],
                );
            }
        }
        return emit(Op::Vector(VectorOp::Or), destination, vec![t1, t2]);
    }
    if name == "bic"
        && let (Some(lhs), Some(rhs)) = (lhs.clone(), rhs.clone())
    {
        return emit(Op::Vector(VectorOp::AndNot), destination, vec![rhs, lhs]);
    }
    let operation = match name {
        "add" => VectorOp::Add(bytes),
        "sub" => VectorOp::Subtract(bytes),
        "mul" => VectorOp::Multiply(bytes),
        "and" => VectorOp::And,
        "orr" => VectorOp::Or,
        "eor" => VectorOp::Xor,
        "zip1" => VectorOp::UnpackLow(bytes),
        "zip2" => VectorOp::UnpackHigh(bytes),
        "uzp1" => VectorOp::UnzipLow(bytes),
        "uzp2" => VectorOp::UnzipHigh(bytes),
        _ => return Some(false),
    };
    if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
        if width == 16 && operation == VectorOp::Or && lhs == rhs {
            emit(Op::Copy, destination, vec![lhs])
        } else {
            emit(Op::Vector(operation), destination, vec![lhs, rhs])
        }
    } else {
        Some(false)
    }
}

struct X86OpMeta<'a> {
    base: &'a str,
    mask: Option<VarNode>,
    zeroing: bool,
    broadcast_bytes: Option<u8>,
}

fn parse_x86_decorators(raw: &str) -> X86OpMeta<'_> {
    let mut base = raw.trim();
    let mut mask = None;
    let mut zeroing = false;
    let mut broadcast_bytes = None;
    if let Some(brace_pos) = base.find('{') {
        let prefix = base[..brace_pos].trim();
        let mut rest = &base[brace_pos..];
        base = prefix;
        while let Some(open) = rest.find('{') {
            let Some(close) = rest[open + 1..].find('}') else {
                break;
            };
            let tag = rest[open + 1..open + 1 + close].trim();
            if tag.eq_ignore_ascii_case("z") {
                zeroing = true;
            } else if let Some(kidx) = tag.strip_prefix('k')
                && kidx.parse::<u8>().is_ok_and(|k| k < 8)
            {
                if kidx != "0" {
                    mask = Some(VarNode::reg(format!("k{kidx}"), 8));
                }
            } else if let Some(count_str) = tag.strip_prefix("1to")
                && let Ok(count) = count_str.parse::<u16>()
                && count > 0
            {
                // On 512-bit: 1to16 -> 4B, 1to8 -> 8B; 256-bit: 1to8 -> 4B, 1to4 -> 8B; 128-bit: 1to4 -> 4B, 1to2 -> 8B
                broadcast_bytes = if base.contains("dword") {
                    Some(4)
                } else if base.contains("qword") {
                    Some(8)
                } else {
                    Some(if count >= 8 { 4 } else { 8 })
                };
            }
            rest = &rest[open + 1 + close + 1..];
        }
    }
    X86OpMeta {
        base,
        mask,
        zeroing,
        broadcast_bytes,
    }
}

fn x86_vec_register(arch: Architecture, operand: &str) -> Option<VarNode> {
    let limit = if arch == Architecture::X86_64 { 32 } else { 8 };
    let (bytes, index) = operand
        .strip_prefix("xmm")
        .map(|index| (16u16, index))
        .or_else(|| operand.strip_prefix("ymm").map(|index| (32u16, index)))
        .or_else(|| operand.strip_prefix("zmm").map(|index| (64u16, index)))?;
    let idx = index.parse::<u8>().ok()?;
    if idx >= limit {
        return None;
    }
    let mut node = parse_atom(arch, operand);
    node.size = bytes;
    Some(node)
}

fn x86_k_register(operand: &str) -> Option<VarNode> {
    let idx = operand.trim().strip_prefix('k')?.parse::<u8>().ok()?;
    (idx < 8).then(|| VarNode::reg(format!("k{idx}"), 8))
}

fn evex_elem_bytes(name: &str) -> u8 {
    if name.ends_with('b') || name.ends_with("i8") {
        1
    } else if name.ends_with('w') || name.ends_with("i16") {
        2
    } else if name.ends_with('q')
        || name.ends_with("pd")
        || name.ends_with("64")
        || (name.ends_with("sd")
            && !matches!(name, "pminsd" | "pmaxsd" | "pcompressd" | "compressd"))
    {
        8
    } else {
        4
    }
}

fn x86_cmp_pred_from_imm(imm: u64, is_fp: bool) -> Option<VectorCmpPred> {
    if is_fp {
        Some(match imm & 0x1f {
            0 | 8 | 16 | 24 => VectorCmpPred::Eq,
            1 | 9 | 17 | 25 => VectorCmpPred::Lt,
            2 | 10 | 18 | 26 => VectorCmpPred::Le,
            3 | 11 => VectorCmpPred::Unord,
            4 | 12 | 20 | 28 => VectorCmpPred::Ne,
            7 | 15 => VectorCmpPred::Ord,
            13 | 21 | 29 => VectorCmpPred::Ge,
            14 | 22 | 30 => VectorCmpPred::Gt,
            _ => return None,
        })
    } else {
        Some(match imm & 7 {
            0 => VectorCmpPred::Eq,
            1 => VectorCmpPred::Lt,
            2 => VectorCmpPred::Le,
            4 => VectorCmpPred::Ne,
            5 => VectorCmpPred::Ge,
            6 => VectorCmpPred::Gt,
            _ => return None,
        })
    }
}

pub(super) fn x86(
    arch: Architecture,
    instruction: &Instruction,
    operands: &[&str],
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    x86_mnem(
        arch,
        instruction.mnemonic.as_str(),
        instruction,
        operands,
        frame,
        seq,
        out,
    )
}

pub(super) fn x86_mnem(
    arch: Architecture,
    mnemonic: &str,
    instruction: &Instruction,
    operands: &[&str],
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let address = instruction.address;
    if mnemonic == "vzeroupper" && operands.is_empty() {
        let count = if arch == Architecture::X86_64 { 16 } else { 8 };
        for index in 0..count {
            let register = format!("xmm{index}");
            out.push(ZirInsn {
                address,
                op: Op::ZExt,
                output: Some(VarNode::reg(&register, 64)),
                inputs: vec![VarNode::reg(&register, 16)],
                note: None,
            });
        }
        return true;
    }

    // Opmask instructions: kmov*, kand*, kor*, kandn*, knot*, kxor*, kshift*
    if mnemonic.starts_with('k') && operands.len() >= 2 {
        let mask_bytes = match mnemonic.as_bytes().last() {
            Some(b'b') => 1u16,
            Some(b'w') => 2u16,
            Some(b'd') => 4u16,
            Some(b'q') => 8u16,
            _ => 8u16,
        };
        let dst_meta = parse_x86_decorators(operands[0]);
        if mnemonic.starts_with("kmov") && operands.len() == 2 {
            let src = operands[1].trim();
            if dst_meta.base.contains('[') {
                let Some(src_k) = x86_k_register(src) else {
                    return false;
                };
                let (ptr, _) = mem_expr_ir(
                    arch,
                    address,
                    seq,
                    dst_meta.base,
                    instruction.data_target,
                    frame,
                    out,
                );
                let val = next_temp(address, seq, mask_bytes);
                out.push(ZirInsn {
                    address,
                    op: Op::Trunc,
                    output: Some(val.clone()),
                    inputs: vec![src_k],
                    note: None,
                });
                out.push(ZirInsn {
                    address,
                    op: Op::Store,
                    output: None,
                    inputs: vec![ptr, val],
                    note: None,
                });
                return true;
            }
            let rhs = if src.contains('[') {
                let (ptr, _) =
                    mem_expr_ir(arch, address, seq, src, instruction.data_target, frame, out);
                let loaded = next_temp(address, seq, mask_bytes);
                out.push(ZirInsn {
                    address,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![ptr],
                    note: None,
                });
                loaded
            } else if let Some(sk) = x86_k_register(src) {
                sk
            } else {
                parse_atom(arch, src)
            };
            if let Some(dk) = x86_k_register(dst_meta.base) {
                let masked_rhs = if mask_bytes < 8 {
                    let t = next_temp(address, seq, 8);
                    let mut r = rhs;
                    r.size = mask_bytes;
                    out.push(ZirInsn {
                        address,
                        op: Op::ZExt,
                        output: Some(t.clone()),
                        inputs: vec![r],
                        note: None,
                    });
                    t
                } else {
                    rhs
                };
                out.push(ZirInsn {
                    address,
                    op: Op::Copy,
                    output: Some(dk),
                    inputs: vec![masked_rhs],
                    note: None,
                });
                return true;
            } else if let Some(sk) = x86_k_register(src) {
                let dgpr = parse_atom(arch, dst_meta.base);
                out.push(ZirInsn {
                    address,
                    op: if dgpr.size == sk.size {
                        Op::Copy
                    } else {
                        Op::Trunc
                    },
                    output: Some(dgpr),
                    inputs: vec![sk],
                    note: None,
                });
                return true;
            }
        }
        if mnemonic.starts_with("knot")
            && operands.len() == 2
            && let (Some(dk), Some(sk)) =
                (x86_k_register(dst_meta.base), x86_k_register(operands[1]))
        {
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::MaskNot),
                output: Some(dk),
                inputs: vec![sk],
                note: None,
            });
            return true;
        }
        if operands.len() == 3
            && let (Some(dk), Some(k1), Some(k2)) = (
                x86_k_register(dst_meta.base),
                x86_k_register(operands[1]),
                x86_k_register(operands[2]),
            )
        {
            let op = match &mnemonic[..mnemonic.len().saturating_sub(1)] {
                "kand" => Some(VectorOp::MaskAnd),
                "kor" => Some(VectorOp::MaskOr),
                "kandn" => Some(VectorOp::MaskAndNot),
                "kxor" => Some(VectorOp::MaskXor),
                _ => None,
            };
            if let Some(op) = op {
                out.push(ZirInsn {
                    address,
                    op: Op::Vector(op),
                    output: Some(dk),
                    inputs: vec![k1, k2],
                    note: None,
                });
                return true;
            }
        }
        if (mnemonic.starts_with("kshiftl") || mnemonic.starts_with("kshiftr"))
            && operands.len() == 3
            && let (Some(dk), Some(sk), Some(imm)) = (
                x86_k_register(dst_meta.base),
                x86_k_register(operands[1]),
                immediate(operands[2]),
            )
        {
            let op = if mnemonic.starts_with("kshiftl") {
                VectorOp::MaskShiftLeft(imm as u8)
            } else {
                VectorOp::MaskShiftRight(imm as u8)
            };
            out.push(ZirInsn {
                address,
                op: Op::Vector(op),
                output: Some(dk),
                inputs: vec![sk],
                note: None,
            });
            return true;
        }
    }

    let vex = mnemonic.starts_with('v');
    let name = mnemonic.strip_prefix('v').unwrap_or(mnemonic);
    let moves = matches!(
        name,
        "movdqa"
            | "movdqu"
            | "movdqa32"
            | "movdqa64"
            | "movdqu8"
            | "movdqu16"
            | "movdqu32"
            | "movdqu64"
            | "movaps"
            | "movups"
            | "movapd"
            | "movupd"
    );
    let register = |operand: &str| -> Option<VarNode> {
        let meta = parse_x86_decorators(operand);
        x86_vec_register(arch, meta.base)
    };
    // Half-XMM register/memory moves: `movhps`, `movhpd`, `movlps`, `movlpd`, `movhlps`, `movlhps`
    if matches!(
        name,
        "movhps" | "movhpd" | "movlps" | "movlpd" | "movhlps" | "movlhps"
    ) {
        if matches!(name, "movhlps" | "movlhps") {
            let (dst_op, base_op, src_op) = match operands {
                [d, s] if !vex => (*d, *d, *s),
                [d, b, s] if vex => (*d, *b, *s),
                _ => return false,
            };
            if let (Some(dst), Some(base), Some(src)) =
                (register(dst_op), register(base_op), register(src_op))
                && dst.size == 16
                && base.size == 16
                && src.size == 16
            {
                if name == "movlhps" {
                    out.push(ZirInsn {
                        address,
                        op: Op::Vector(VectorOp::UnpackLow(8)),
                        output: Some(dst),
                        inputs: vec![base, src],
                        note: Some("movlhps".into()),
                    });
                } else {
                    out.push(ZirInsn {
                        address,
                        op: Op::Vector(VectorOp::UnpackHigh(8)),
                        output: Some(dst),
                        inputs: vec![src, base],
                        note: Some("movhlps".into()),
                    });
                }
                return true;
            }
            return false;
        }
        let dst_lane = u8::from(matches!(name, "movhps" | "movhpd"));
        match operands {
            [dst_op, src_op] if dst_op.contains('[') => {
                let Some(src_vec) = register(src_op).filter(|v| v.size == 16) else {
                    return false;
                };
                let (ptr, _) = mem_expr_ir(
                    arch,
                    address,
                    seq,
                    dst_op,
                    instruction.data_target,
                    frame,
                    out,
                );
                let extracted = next_temp(address, seq, 8);
                out.push(ZirInsn {
                    address,
                    op: Op::Vector(VectorOp::Extract {
                        lane: dst_lane,
                        bytes: 8,
                    }),
                    output: Some(extracted.clone()),
                    inputs: vec![src_vec],
                    note: None,
                });
                out.push(ZirInsn {
                    address,
                    op: Op::Store,
                    output: None,
                    inputs: vec![ptr, extracted],
                    note: (name == "movlps").then(|| "storel_ps".to_owned()),
                });
                return true;
            }
            [dst_op, src_op] if !vex && src_op.contains('[') => {
                let Some(dst_vec) = register(dst_op).filter(|v| v.size == 16) else {
                    return false;
                };
                let (ptr, _) = mem_expr_ir(
                    arch,
                    address,
                    seq,
                    src_op,
                    instruction.data_target,
                    frame,
                    out,
                );
                let loaded = next_temp(address, seq, 8);
                out.push(ZirInsn {
                    address,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![ptr],
                    note: None,
                });
                out.push(ZirInsn {
                    address,
                    op: Op::Vector(VectorOp::Insert {
                        lane: dst_lane,
                        bytes: 8,
                    }),
                    output: Some(dst_vec.clone()),
                    inputs: vec![dst_vec, loaded],
                    note: (name == "movhps").then(|| "loadh_ps".into()),
                });
                return true;
            }
            [dst_op, base_op, src_op] if vex && src_op.contains('[') => {
                let (Some(dst_vec), Some(base_vec)) = (
                    register(dst_op).filter(|v| v.size >= 16),
                    register(base_op).filter(|v| v.size >= 16),
                ) else {
                    return false;
                };
                let (ptr, _) = mem_expr_ir(
                    arch,
                    address,
                    seq,
                    src_op,
                    instruction.data_target,
                    frame,
                    out,
                );
                let loaded = next_temp(address, seq, 8);
                out.push(ZirInsn {
                    address,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![ptr],
                    note: None,
                });
                out.push(ZirInsn {
                    address,
                    op: Op::Vector(VectorOp::Insert {
                        lane: dst_lane,
                        bytes: 8,
                    }),
                    output: Some(dst_vec),
                    inputs: vec![base_vec, loaded],
                    note: (name == "movhps").then(|| "loadh_ps".into()),
                });
                return true;
            }
            _ => return false,
        }
    }

    let scalar_move_bytes = match name {
        "movd" => Some(4u16),
        "movq" => Some(8u16),
        _ => None,
    };

    // Scalar-to-vector / vector-to-scalar `movd`/`movq`/`vmovd`/`vmovq`
    if let (Some(elem_bytes), [dst_op, src_op]) = (scalar_move_bytes, operands)
        && (register(dst_op).is_some() || register(src_op).is_some())
    {
        if dst_op.contains('[') {
            let Some(src_vec) = register(src_op) else {
                return false;
            };
            let (pointer, _) = mem_expr_ir(
                arch,
                address,
                seq,
                dst_op,
                instruction.data_target,
                frame,
                out,
            );
            let trunc = next_temp(address, seq, elem_bytes);
            out.push(ZirInsn {
                address,
                op: Op::Trunc,
                output: Some(trunc.clone()),
                inputs: vec![src_vec],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![pointer, trunc],
                note: None,
            });
            return true;
        }
        if let Some(mut dst_vec) = register(dst_op) {
            let right = if src_op.contains('[') {
                let (pointer, _) = mem_expr_ir(
                    arch,
                    address,
                    seq,
                    src_op,
                    instruction.data_target,
                    frame,
                    out,
                );
                let loaded = next_temp(address, seq, elem_bytes);
                out.push(ZirInsn {
                    address,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![pointer],
                    note: None,
                });
                loaded
            } else if let Some(src_vec) = register(src_op) {
                let trunc = next_temp(address, seq, elem_bytes);
                out.push(ZirInsn {
                    address,
                    op: Op::Trunc,
                    output: Some(trunc.clone()),
                    inputs: vec![src_vec],
                    note: None,
                });
                trunc
            } else {
                let mut gpr = parse_atom(arch, src_op);
                gpr.size = elem_bytes;
                gpr
            };
            let zext_note = if name == "movq" && elem_bytes == 8 && src_op.contains('[') {
                Some("loadl_epi64".into())
            } else if name == "movd" && elem_bytes == 4 && (!vex || dst_vec.size == 16) {
                Some("cvtsi32_si128".into())
            } else {
                None
            };
            if vex {
                dst_vec.size = dst_vec.size.max(32);
            }
            out.push(ZirInsn {
                address,
                op: Op::ZExt,
                output: Some(dst_vec),
                inputs: vec![right],
                note: zext_note,
            });
            return true;
        }
        if let Some(src_vec) = register(src_op) {
            let mut gpr = parse_atom(arch, dst_op);
            gpr.size = elem_bytes;
            out.push(ZirInsn {
                address,
                op: Op::Trunc,
                output: Some(gpr),
                inputs: vec![src_vec],
                note: None,
            });
            return true;
        }
    }

    if name == "pmovmskb"
        && let [dst_op, src_op] = operands
        && !dst_op.contains('[')
        && let Some(src_vec) = register(src_op)
    {
        let gpr = parse_atom(arch, dst_op);
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::MoveMask(1)),
            output: Some(gpr),
            inputs: vec![src_vec],
            note: None,
        });
        return true;
    }

    // AVX-512 Broadcast: `vpbroadcastb/w/d/q`, `vbroadcastss/sd`
    if vex
        && matches!(
            name,
            "pbroadcastb"
                | "pbroadcastw"
                | "pbroadcastd"
                | "pbroadcastq"
                | "broadcastss"
                | "broadcastsd"
        )
        && operands.len() == 2
    {
        let dst_meta = parse_x86_decorators(operands[0]);
        let Some(dst) = x86_vec_register(arch, dst_meta.base) else {
            return false;
        };
        let bbytes = match name {
            "pbroadcastb" => 1u8,
            "pbroadcastw" => 2u8,
            "pbroadcastd" | "broadcastss" => 4u8,
            _ => 8u8,
        };
        let src_meta = parse_x86_decorators(operands[1]);
        let scalar = if src_meta.base.contains('[') {
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                src_meta.base,
                instruction.data_target,
                frame,
                out,
            );
            let ld = next_temp(address, seq, u16::from(bbytes));
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(ld.clone()),
                inputs: vec![ptr],
                note: None,
            });
            ld
        } else if let Some(sv) = x86_vec_register(arch, src_meta.base) {
            let tr = next_temp(address, seq, u16::from(bbytes));
            out.push(ZirInsn {
                address,
                op: Op::Trunc,
                output: Some(tr.clone()),
                inputs: vec![sv],
                note: None,
            });
            tr
        } else {
            let mut gpr = parse_atom(arch, src_meta.base);
            gpr.size = u16::from(bbytes);
            gpr
        };
        emit_x86_with_mask(
            address,
            seq,
            dst,
            dst_meta.mask,
            dst_meta.zeroing,
            bbytes,
            Op::Vector(VectorOp::Splat(bbytes)),
            vec![scalar],
            out,
        );
        return true;
    }

    // AVX-512 Compress / Expand: `vcompressps/pd`, `vpcompressd/q/w/b`, `vexpandps/pd`, `vpexpandd/q/w/b`
    if vex
        && matches!(
            name,
            "compressps"
                | "compresspd"
                | "compressd"
                | "compressq"
                | "pcompressb"
                | "pcompressw"
                | "pcompressd"
                | "pcompressq"
                | "expandps"
                | "expandpd"
                | "expandd"
                | "expandq"
                | "pexpandb"
                | "pexpandw"
                | "pexpandd"
                | "pexpandq"
        )
        && operands.len() == 2
    {
        let elem_bytes = evex_elem_bytes(name);
        let dst_meta = parse_x86_decorators(operands[0]);
        let src_meta = parse_x86_decorators(operands[1]);
        let is_compress = name.contains("compress");
        if is_compress && dst_meta.base.contains('[') {
            let Some(src_vec) = x86_vec_register(arch, src_meta.base) else {
                return false;
            };
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                dst_meta.base,
                instruction.data_target,
                frame,
                out,
            );
            let mask = dst_meta
                .mask
                .unwrap_or_else(|| VarNode::constant(u64::MAX, 8));
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::CompressStore { bytes: elem_bytes }),
                output: None,
                inputs: vec![mask, ptr, src_vec],
                note: None,
            });
            return true;
        }
        let Some(dst_vec) = x86_vec_register(arch, dst_meta.base) else {
            return false;
        };
        if !is_compress && src_meta.base.contains('[') {
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                src_meta.base,
                instruction.data_target,
                frame,
                out,
            );
            let mask = dst_meta
                .mask
                .unwrap_or_else(|| VarNode::constant(u64::MAX, 8));
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::ExpandLoad {
                    bytes: elem_bytes,
                    zeroing: dst_meta.zeroing,
                }),
                output: Some(dst_vec.clone()),
                inputs: vec![mask, ptr, dst_vec],
                note: None,
            });
            return true;
        }
        let Some(src_vec) = load_x86_vec_or_broadcast(
            arch,
            address,
            seq,
            src_meta,
            dst_vec.size,
            instruction.data_target,
            frame,
            None,
            out,
        ) else {
            return false;
        };
        let mask = dst_meta
            .mask
            .unwrap_or_else(|| VarNode::constant(u64::MAX, 8));
        if is_compress {
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::Compress { bytes: elem_bytes }),
                output: Some(dst_vec),
                inputs: vec![mask, src_vec],
                note: None,
            });
        } else {
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::Expand {
                    bytes: elem_bytes,
                    zeroing: dst_meta.zeroing,
                }),
                output: Some(dst_vec.clone()),
                inputs: vec![mask, src_vec, dst_vec],
                note: None,
            });
        }
        return true;
    }

    // AVX-512 / AVX Comparisons producing opmask `kD`: `vpcmp*` / `vcmp*`
    if vex
        && (name.starts_with("pcmp") || name.starts_with("cmp"))
        && operands
            .first()
            .is_some_and(|o| x86_k_register(parse_x86_decorators(o).base).is_some())
    {
        let dst_meta = parse_x86_decorators(operands[0]);
        let Some(dk) = x86_k_register(dst_meta.base) else {
            return false;
        };
        let is_fp = name.ends_with("ps") || name.ends_with("pd");
        let (bytes, fixed_pred) = match name {
            "pcmpeqb" => (1u8, Some(VectorCmpPred::Eq)),
            "pcmpeqw" => (2u8, Some(VectorCmpPred::Eq)),
            "pcmpeqd" => (4u8, Some(VectorCmpPred::Eq)),
            "pcmpeqq" => (8u8, Some(VectorCmpPred::Eq)),
            "pcmpgtb" => (1u8, Some(VectorCmpPred::Gt)),
            "pcmpgtw" => (2u8, Some(VectorCmpPred::Gt)),
            "pcmpgtd" => (4u8, Some(VectorCmpPred::Gt)),
            "pcmpgtq" => (8u8, Some(VectorCmpPred::Gt)),
            "pcmpb" => (1u8, None),
            "pcmpub" => (1u8, None),
            "pcmpw" => (2u8, None),
            "pcmpuw" => (2u8, None),
            "pcmpd" | "pcmpud" | "cmpps" => (4u8, None),
            "pcmpq" | "pcmpuq" | "cmppd" => (8u8, None),
            _ => return false,
        };
        let pred = if let Some(p) = fixed_pred {
            p
        } else if let Some(imm) = operands.get(3).and_then(|s| immediate(s)) {
            let Some(mut p) = x86_cmp_pred_from_imm(imm, is_fp) else {
                return false;
            };
            if !is_fp
                && (name == "pcmpub" || name == "pcmpuw" || name == "pcmpud" || name == "pcmpuq")
            {
                p = match p {
                    VectorCmpPred::Lt => VectorCmpPred::ULt,
                    VectorCmpPred::Le => VectorCmpPred::ULe,
                    VectorCmpPred::Gt => VectorCmpPred::UGt,
                    VectorCmpPred::Ge => VectorCmpPred::UGe,
                    other => other,
                };
            }
            p
        } else {
            return false;
        };
        let Some(lhs) = operands.get(1).and_then(|s| register(s)) else {
            return false;
        };
        let Some(rhs_raw) = operands.get(2) else {
            return false;
        };
        let rhs_meta = parse_x86_decorators(rhs_raw);
        let Some(rhs) = load_x86_vec_or_broadcast(
            arch,
            address,
            seq,
            rhs_meta,
            lhs.size,
            instruction.data_target,
            frame,
            None,
            out,
        ) else {
            return false;
        };
        let cmp_op = if is_fp {
            VectorOp::MaskCmpFloat { bytes, pred }
        } else {
            VectorOp::MaskCmpInt { bytes, pred }
        };
        let cmp_res = if dst_meta.mask.is_some() {
            next_temp(address, seq, 8)
        } else {
            dk.clone()
        };
        out.push(ZirInsn {
            address,
            op: Op::Vector(cmp_op),
            output: Some(cmp_res.clone()),
            inputs: vec![lhs, rhs],
            note: None,
        });
        if let Some(m) = dst_meta.mask {
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::MaskAnd),
                output: Some(dk),
                inputs: vec![m, cmp_res],
                note: None,
            });
        }
        return true;
    }

    // AVX-512 FMA: vfmadd132ps/pd, vfmadd213ps/pd, vfmadd231ps/pd, vfmsub*, vfnmadd*
    if vex
        && (name.starts_with("fmadd") || name.starts_with("fmsub") || name.starts_with("fnmadd"))
        && operands.len() == 3
    {
        let elem_bytes = if name.ends_with("pd") { 8u8 } else { 4u8 };
        let dst_meta = parse_x86_decorators(operands[0]);
        let Some(dst) = x86_vec_register(arch, dst_meta.base) else {
            return false;
        };
        let Some(op2) = register(operands[1]) else {
            return false;
        };
        let op3_meta = parse_x86_decorators(operands[2]);
        let Some(op3) = load_x86_vec_or_broadcast(
            arch,
            address,
            seq,
            op3_meta,
            dst.size,
            instruction.data_target,
            frame,
            None,
            out,
        ) else {
            return false;
        };
        let (ma, mb, mc) = if name.contains("213") {
            (op2, dst.clone(), op3)
        } else if name.contains("132") {
            (dst.clone(), op3, op2)
        } else if name.contains("231") {
            (op2, op3, dst.clone())
        } else {
            return false;
        };
        let fma_op = if name.starts_with("fmadd") {
            VectorOp::FMAdd(elem_bytes)
        } else if name.starts_with("fmsub") {
            VectorOp::FMSub(elem_bytes)
        } else {
            VectorOp::FNMAdd(elem_bytes)
        };
        emit_x86_with_mask(
            address,
            seq,
            dst,
            dst_meta.mask,
            dst_meta.zeroing,
            elem_bytes,
            Op::Vector(fma_op),
            vec![ma, mb, mc],
            out,
        );
        return true;
    }

    // SSE4.1 / AVX2 lane extract: `pextrb/w/d/q`, `vpextrb/w/d/q` (both GPR and memory dst)
    if matches!(name, "pextrb" | "pextrw" | "pextrd" | "pextrq") && operands.len() == 3 {
        let elem_bytes: u8 = match name {
            "pextrb" => 1,
            "pextrw" => 2,
            "pextrd" => 4,
            _ => 8,
        };
        let Some(src_vec) = register(operands[1]) else {
            return false;
        };
        let Some(raw_imm) = immediate(operands[2]) else {
            return false;
        };
        let max_lanes = (src_vec.size.max(16) / u16::from(elem_bytes)) as u64;
        let lane = (raw_imm & max_lanes.saturating_sub(1)) as u8;
        let elem_tmp = next_temp(address, seq, u16::from(elem_bytes));
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Extract {
                lane,
                bytes: elem_bytes,
            }),
            output: Some(elem_tmp.clone()),
            inputs: vec![src_vec],
            note: None,
        });
        if operands[0].contains('[') {
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                operands[0],
                instruction.data_target,
                frame,
                out,
            );
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, elem_tmp],
                note: None,
            });
        } else {
            let dst = parse_atom(arch, operands[0]);
            if dst.size > u16::from(elem_bytes) {
                out.push(ZirInsn {
                    address,
                    op: Op::ZExt,
                    output: Some(dst),
                    inputs: vec![elem_tmp],
                    note: None,
                });
            } else if dst.size < u16::from(elem_bytes) {
                out.push(ZirInsn {
                    address,
                    op: Op::Trunc,
                    output: Some(dst),
                    inputs: vec![elem_tmp],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![elem_tmp],
                    note: None,
                });
            }
        }
        return true;
    }

    // SSE4.1 / AVX2 lane insert: `pinsrb/w/d/q`, `vpinsrb/w/d/q`
    if matches!(name, "pinsrb" | "pinsrw" | "pinsrd" | "pinsrq")
        && ((vex && operands.len() == 4) || (!vex && operands.len() == 3))
    {
        let elem_bytes: u8 = match name {
            "pinsrb" => 1,
            "pinsrw" => 2,
            "pinsrd" => 4,
            _ => 8,
        };
        let (dst_op, base_op, src_op, imm_op) = if vex {
            (operands[0], operands[1], operands[2], operands[3])
        } else {
            (operands[0], operands[0], operands[1], operands[2])
        };
        let (Some(dst), Some(base), Some(raw_imm)) =
            (register(dst_op), register(base_op), immediate(imm_op))
        else {
            return false;
        };
        let max_lanes = (dst.size.max(16) / u16::from(elem_bytes)) as u64;
        let lane = (raw_imm & max_lanes.saturating_sub(1)) as u8;
        let val = if src_op.contains('[') {
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                src_op,
                instruction.data_target,
                frame,
                out,
            );
            let loaded = next_temp(address, seq, u16::from(elem_bytes));
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![ptr],
                note: None,
            });
            loaded
        } else {
            let atom = parse_atom(arch, src_op);
            if atom.size > u16::from(elem_bytes) {
                let trunc = next_temp(address, seq, u16::from(elem_bytes));
                out.push(ZirInsn {
                    address,
                    op: Op::Trunc,
                    output: Some(trunc.clone()),
                    inputs: vec![atom],
                    note: None,
                });
                trunc
            } else {
                atom
            }
        };
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Insert {
                lane,
                bytes: elem_bytes,
            }),
            output: Some(dst),
            inputs: vec![base, val],
            note: None,
        });
        return true;
    }

    // AVX / AVX2 128-bit lane extract: `vextracti128`, `vextractf128` (both reg and mem dst)
    if vex && matches!(name, "extracti128" | "extractf128") && operands.len() == 3 {
        let Some(src_vec) = register(operands[1]) else {
            return false;
        };
        let Some(raw_imm) = immediate(operands[2]) else {
            return false;
        };
        let half = (raw_imm & 1) as u8;
        let lo = next_temp(address, seq, 8);
        let hi = next_temp(address, seq, 8);
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Extract {
                lane: half * 2,
                bytes: 8,
            }),
            output: Some(lo.clone()),
            inputs: vec![src_vec.clone()],
            note: None,
        });
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Extract {
                lane: half * 2 + 1,
                bytes: 8,
            }),
            output: Some(hi.clone()),
            inputs: vec![src_vec],
            note: None,
        });
        if operands[0].contains('[') {
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                operands[0],
                instruction.data_target,
                frame,
                out,
            );
            let ptr_hi = next_temp(address, seq, ptr.size);
            out.push(ZirInsn {
                address,
                op: Op::Add,
                output: Some(ptr_hi.clone()),
                inputs: vec![ptr.clone(), VarNode::constant(8, ptr.size)],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, lo],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![ptr_hi, hi],
                note: None,
            });
        } else {
            let Some(dst_vec) = register(operands[0]) else {
                return false;
            };
            let t0 = next_temp(address, seq, 16);
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::Insert { lane: 0, bytes: 8 }),
                output: Some(t0.clone()),
                inputs: vec![VarNode::constant(0, 16), lo],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::Insert { lane: 1, bytes: 8 }),
                output: Some(dst_vec),
                inputs: vec![t0, hi],
                note: None,
            });
        }
        return true;
    }

    // AVX / AVX2 128-bit lane insert: `vinserti128`, `vinsertf128`
    if vex && matches!(name, "inserti128" | "insertf128") && operands.len() == 4 {
        let (Some(dst_vec), Some(base_vec), Some(raw_imm)) = (
            register(operands[0]),
            register(operands[1]),
            immediate(operands[3]),
        ) else {
            return false;
        };
        let half = (raw_imm & 1) as u8;
        let (lo, hi) = if operands[2].contains('[') {
            let (ptr, _) = mem_expr_ir(
                arch,
                address,
                seq,
                operands[2],
                instruction.data_target,
                frame,
                out,
            );
            let ptr_hi = next_temp(address, seq, ptr.size);
            out.push(ZirInsn {
                address,
                op: Op::Add,
                output: Some(ptr_hi.clone()),
                inputs: vec![ptr.clone(), VarNode::constant(8, ptr.size)],
                note: None,
            });
            let l = next_temp(address, seq, 8);
            let h = next_temp(address, seq, 8);
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(l.clone()),
                inputs: vec![ptr],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(h.clone()),
                inputs: vec![ptr_hi],
                note: None,
            });
            (l, h)
        } else {
            let Some(src_vec) = register(operands[2]) else {
                return false;
            };
            let l = next_temp(address, seq, 8);
            let h = next_temp(address, seq, 8);
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::Extract { lane: 0, bytes: 8 }),
                output: Some(l.clone()),
                inputs: vec![src_vec.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::Extract { lane: 1, bytes: 8 }),
                output: Some(h.clone()),
                inputs: vec![src_vec],
                note: None,
            });
            (l, h)
        };
        let t0 = next_temp(address, seq, dst_vec.size);
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Insert {
                lane: half * 2,
                bytes: 8,
            }),
            output: Some(t0.clone()),
            inputs: vec![base_vec, lo],
            note: None,
        });
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Insert {
                lane: half * 2 + 1,
                bytes: 8,
            }),
            output: Some(dst_vec),
            inputs: vec![t0, hi],
            note: None,
        });
        return true;
    }

    // Permutes: `vpermq/d/ps/pd`
    if vex && matches!(name, "permq" | "permpd" | "permd" | "permps") && operands.len() == 3 {
        let elem_bytes = if matches!(name, "permq" | "permpd") {
            8u8
        } else {
            4u8
        };
        let dst_meta = parse_x86_decorators(operands[0]);
        let Some(dst) = x86_vec_register(arch, dst_meta.base) else {
            return false;
        };
        if let Some(imm) = immediate(operands[2]) {
            let src_meta = parse_x86_decorators(operands[1]);
            let Some(src) = load_x86_vec_or_broadcast(
                arch,
                address,
                seq,
                src_meta,
                dst.size,
                instruction.data_target,
                frame,
                None,
                out,
            ) else {
                return false;
            };
            emit_x86_with_mask(
                address,
                seq,
                dst,
                dst_meta.mask,
                dst_meta.zeroing,
                elem_bytes,
                Op::Vector(VectorOp::PermuteImm {
                    bytes: elem_bytes,
                    imm: imm as u8,
                }),
                vec![src],
                out,
            );
            return true;
        }
        let Some(idx_vec) = register(operands[1]) else {
            return false;
        };
        let src_meta = parse_x86_decorators(operands[2]);
        let Some(src_vec) = load_x86_vec_or_broadcast(
            arch,
            address,
            seq,
            src_meta,
            dst.size,
            instruction.data_target,
            frame,
            None,
            out,
        ) else {
            return false;
        };
        emit_x86_with_mask(
            address,
            seq,
            dst,
            dst_meta.mask,
            dst_meta.zeroing,
            elem_bytes,
            Op::Vector(VectorOp::Permute { bytes: elem_bytes }),
            vec![idx_vec, src_vec],
            out,
        );
        return true;
    }

    let (destination, lhs, rhs, shuffle) = match operands {
        [destination, count] if !vex && matches!(name, "pslldq" | "psrldq") => {
            let Some(count) = immediate(count) else {
                return false;
            };
            let n = u8::try_from(count).unwrap_or(16).min(16);
            let op = if name == "pslldq" {
                VectorOp::ShiftBytesLeft(n)
            } else {
                VectorOp::ShiftBytesRight(n)
            };
            (*destination, None, *destination, Some(op))
        }
        [destination, source, count] if vex && matches!(name, "pslldq" | "psrldq") => {
            let Some(count) = immediate(count) else {
                return false;
            };
            let n = u8::try_from(count).unwrap_or(16).min(16);
            let op = if name == "pslldq" {
                VectorOp::ShiftBytesLeft(n)
            } else {
                VectorOp::ShiftBytesRight(n)
            };
            (*destination, None, *source, Some(op))
        }
        [destination, source, selectors] if matches!(name, "pshufd" | "pshuflw" | "pshufhw") => {
            let Some(selectors) = immediate(selectors).and_then(|value| u8::try_from(value).ok())
            else {
                return false;
            };
            let op = match name {
                "pshufd" => VectorOp::Shuffle32(selectors),
                "pshuflw" => VectorOp::ShuffleLow16(selectors),
                "pshufhw" => VectorOp::ShuffleHigh16(selectors),
                _ => unreachable!(),
            };
            (*destination, None, *source, Some(op))
        }
        [destination, source] if matches!(name, "cvtdq2ps" | "cvttps2dq") => {
            let op = if name == "cvtdq2ps" {
                VectorOp::CvtI32ToF32
            } else {
                VectorOp::CvtF32ToI32Trunc
            };
            (*destination, None, *source, Some(op))
        }
        [destination, rhs, selectors] if !vex && name == "shufps" => {
            let Some(selectors) = immediate(selectors).and_then(|value| u8::try_from(value).ok())
            else {
                return false;
            };
            (
                *destination,
                Some(*destination),
                *rhs,
                Some(VectorOp::ShuffleFloat32(selectors)),
            )
        }
        [destination, lhs, rhs, selectors] if vex && name == "shufps" => {
            let Some(selectors) = immediate(selectors).and_then(|value| u8::try_from(value).ok())
            else {
                return false;
            };
            (
                *destination,
                Some(*lhs),
                *rhs,
                Some(VectorOp::ShuffleFloat32(selectors)),
            )
        }
        [destination, source] if !vex || moves => (*destination, Some(*destination), *source, None),
        [destination, lhs, rhs] if vex && !moves => (*destination, Some(*lhs), *rhs, None),
        _ => return false,
    };

    let dst_meta = parse_x86_decorators(destination);
    let rhs_meta = parse_x86_decorators(rhs);

    let Some(width) = register(destination)
        .or_else(|| register(rhs))
        .map(|node| node.size)
    else {
        return false;
    };
    if !vex && width != 16 {
        return false;
    }
    let aligned = if matches!(
        name,
        "movdqa" | "movdqa32" | "movdqa64" | "movaps" | "movapd"
    ) {
        Some(if vex {
            "aligned_vector".to_owned()
        } else {
            "sse_aligned_vector".to_owned()
        })
    } else if matches!(name, "movdqu" | "movups" | "movupd") && (!vex || width == 16) {
        Some("unaligned_vector".to_owned())
    } else {
        None
    };
    let elem_bytes = evex_elem_bytes(name);

    // Memory stores (including masked EVEX stores!)
    if moves && dst_meta.base.contains('[') {
        let Some(source) = x86_vec_register(arch, rhs_meta.base).filter(|node| node.size == width)
        else {
            return false;
        };
        let (pointer, _) = mem_expr_ir(
            arch,
            address,
            seq,
            dst_meta.base,
            instruction.data_target,
            frame,
            out,
        );
        if let Some(mask) = dst_meta.mask {
            out.push(ZirInsn {
                address,
                op: Op::Vector(VectorOp::MaskedStore { bytes: elem_bytes }),
                output: None,
                inputs: vec![mask, pointer, source],
                note: aligned,
            });
        } else {
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![pointer, source],
                note: aligned,
            });
        }
        return true;
    }

    let packed_op = |name| {
        Some(match name {
            "paddb" => VectorOp::Add(1),
            "paddw" => VectorOp::Add(2),
            "paddd" => VectorOp::Add(4),
            "paddq" => VectorOp::Add(8),
            "psubb" => VectorOp::Subtract(1),
            "psubw" => VectorOp::Subtract(2),
            "psubd" => VectorOp::Subtract(4),
            "psubq" => VectorOp::Subtract(8),
            "pmullw" => VectorOp::Multiply(2),
            "pmulld" => VectorOp::Multiply(4),
            "pmullq" => VectorOp::Multiply(8),
            "pmuludq" => VectorOp::MulU32To64,
            "pcmpeqb" => VectorOp::Equal(1),
            "pcmpeqw" => VectorOp::Equal(2),
            "pcmpeqd" => VectorOp::Equal(4),
            "pcmpeqq" => VectorOp::Equal(8),
            "pcmpgtb" => VectorOp::SignedGreater(1),
            "pcmpgtw" => VectorOp::SignedGreater(2),
            "pcmpgtd" => VectorOp::SignedGreater(4),
            "pcmpgtq" => VectorOp::SignedGreater(8),
            "punpcklbw" => VectorOp::UnpackLow(1),
            "punpcklwd" => VectorOp::UnpackLow(2),
            "punpckldq" | "unpcklps" => VectorOp::UnpackLow(4),
            "punpcklqdq" => VectorOp::UnpackLow(8),
            "punpckhbw" => VectorOp::UnpackHigh(1),
            "punpckhwd" => VectorOp::UnpackHigh(2),
            "punpckhdq" | "unpckhps" => VectorOp::UnpackHigh(4),
            "punpckhqdq" => VectorOp::UnpackHigh(8),
            "packuswb" => VectorOp::PackUnsignedSaturate(1),
            "packusdw" => VectorOp::PackUnsignedSaturate(2),
            "packsswb" => VectorOp::PackSignedSaturate(1),
            "packssdw" => VectorOp::PackSignedSaturate(2),
            "pand" | "pandd" | "pandq" | "andps" | "andpd" => VectorOp::And,
            "pandn" | "pandnd" | "pandnq" | "andnps" | "andnpd" => VectorOp::AndNot,
            "por" | "pord" | "porq" | "orps" | "orpd" => VectorOp::Or,
            "pxor" | "pxord" | "pxorq" | "xorps" | "xorpd" => VectorOp::Xor,
            "addps" => VectorOp::FAdd(4),
            "addpd" => VectorOp::FAdd(8),
            "subps" => VectorOp::FSub(4),
            "subpd" => VectorOp::FSub(8),
            "mulps" => VectorOp::FMul(4),
            "mulpd" => VectorOp::FMul(8),
            "divps" => VectorOp::FDiv(4),
            "divpd" => VectorOp::FDiv(8),
            "minps" => VectorOp::FMin(4),
            "minpd" => VectorOp::FMin(8),
            "maxps" => VectorOp::FMax(4),
            "maxpd" => VectorOp::FMax(8),
            "psllw" => VectorOp::Shl(2),
            "pslld" => VectorOp::Shl(4),
            "psllq" => VectorOp::Shl(8),
            "psrlw" => VectorOp::LShr(2),
            "psrld" => VectorOp::LShr(4),
            "psrlq" => VectorOp::LShr(8),
            "psraw" => VectorOp::AShr(2),
            "psrad" => VectorOp::AShr(4),
            "psraq" => VectorOp::AShr(8),
            "pminsd" => VectorOp::SMin(4),
            "pminsq" => VectorOp::SMin(8),
            "pmaxsd" => VectorOp::SMax(4),
            "pmaxsq" => VectorOp::SMax(8),
            "pminud" => VectorOp::UMin(4),
            "pminuq" => VectorOp::UMin(8),
            "pmaxud" => VectorOp::UMax(4),
            "pmaxuq" => VectorOp::UMax(8),
            "pshufb" => VectorOp::ShuffleBytes,
            _ => return None,
        })
    };

    let operation = if moves {
        None
    } else if let Some(operation) = shuffle.or_else(|| packed_op(name)) {
        Some(operation)
    } else {
        return false;
    };

    let Some(mut dst) = x86_vec_register(arch, dst_meta.base).filter(|node| node.size == width)
    else {
        return false;
    };
    let left = lhs.and_then(register).filter(|node| node.size == width);
    if !moves && shuffle.is_none() && left.is_none() {
        return false;
    }

    // Masked memory load: `vmovdqu32 zmm0 {k1} {z}, [rsi]`
    if moves
        && rhs_meta.base.contains('[')
        && let Some(mask) = dst_meta.mask
    {
        let (pointer, _) = mem_expr_ir(
            arch,
            address,
            seq,
            rhs_meta.base,
            instruction.data_target,
            frame,
            out,
        );
        if vex && dst.size < 32 {
            dst.size = 32;
        }
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::MaskedLoad {
                bytes: elem_bytes,
                zeroing: dst_meta.zeroing,
                signed_ext: false,
            }),
            output: Some(dst.clone()),
            inputs: vec![mask, pointer, dst],
            note: aligned,
        });
        return true;
    }

    let mut extra_note: Option<String> = match name {
        "unpcklps" | "unpckhps" => Some("ps".into()),
        _ => None,
    };
    let right = if let Some(VectorOp::Shl(b) | VectorOp::LShr(b) | VectorOp::AShr(b)) = operation
        && let Some(shift_imm) = immediate(rhs_meta.base)
    {
        extra_note = Some(format!("imm_shift:{shift_imm}"));
        let splat = next_temp(address, seq, width);
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Splat(b)),
            output: Some(splat.clone()),
            inputs: vec![VarNode::constant(shift_imm, u16::from(b))],
            note: None,
        });
        splat
    } else {
        let Some(right) = load_x86_vec_or_broadcast(
            arch,
            address,
            seq,
            rhs_meta,
            width,
            instruction.data_target,
            frame,
            aligned.clone(),
            out,
        ) else {
            return false;
        };
        right
    };

    // A VEX-encoded 128-bit write clears the upper half of the aliased YMM register (and EVEX clears up to ZMM).
    if vex && dst.size < 32 {
        dst.size = 32;
    }

    if dst_meta.mask.is_none()
        && let Some(operation) = operation
        && left.as_ref() == Some(&right)
        && matches!(
            operation,
            VectorOp::Xor | VectorOp::Subtract(_) | VectorOp::Equal(_)
        )
    {
        let constant = if matches!(operation, VectorOp::Equal(_)) {
            u64::MAX
        } else {
            0
        };
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Splat(8)),
            output: Some(dst),
            inputs: vec![VarNode::constant(constant, 8)],
            note: None,
        });
        return true;
    }

    if let Some(operation) = operation {
        let inputs: Vec<VarNode> = left.into_iter().chain([right]).collect();
        let has_mask = dst_meta.mask.is_some();
        emit_x86_with_mask(
            address,
            seq,
            dst,
            dst_meta.mask,
            dst_meta.zeroing,
            elem_bytes,
            Op::Vector(operation),
            inputs,
            out,
        );
        if !has_mask
            && let Some(note) = extra_note
            && let Some(last) = out.last_mut()
        {
            last.note = Some(note);
        }
    } else {
        let op = if dst.size == right.size {
            Op::Copy
        } else {
            Op::ZExt
        };
        emit_x86_with_mask(
            address,
            seq,
            dst,
            dst_meta.mask,
            dst_meta.zeroing,
            elem_bytes,
            op,
            vec![right],
            out,
        );
    }
    true
}

#[allow(clippy::too_many_arguments)]
fn load_x86_vec_or_broadcast(
    arch: Architecture,
    address: u64,
    seq: &mut u64,
    meta: X86OpMeta<'_>,
    width: u16,
    data_target: Option<u64>,
    frame: Frame,
    aligned: Option<String>,
    out: &mut Vec<ZirInsn>,
) -> Option<VarNode> {
    if let Some(bbytes) = meta.broadcast_bytes {
        let scalar = if meta.base.contains('[') {
            let (pointer, _) = mem_expr_ir(arch, address, seq, meta.base, data_target, frame, out);
            let ld = next_temp(address, seq, u16::from(bbytes));
            out.push(ZirInsn {
                address,
                op: Op::Load,
                output: Some(ld.clone()),
                inputs: vec![pointer],
                note: None,
            });
            ld
        } else {
            let mut gpr = parse_atom(arch, meta.base);
            gpr.size = u16::from(bbytes);
            gpr
        };
        let splat = next_temp(address, seq, width);
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::Splat(bbytes)),
            output: Some(splat.clone()),
            inputs: vec![scalar],
            note: None,
        });
        return Some(splat);
    }
    if meta.base.contains('[') {
        let (pointer, _) = mem_expr_ir(arch, address, seq, meta.base, data_target, frame, out);
        let loaded = next_temp(address, seq, width);
        out.push(ZirInsn {
            address,
            op: Op::Load,
            output: Some(loaded.clone()),
            inputs: vec![pointer],
            note: aligned,
        });
        Some(loaded)
    } else {
        x86_vec_register(arch, meta.base).filter(|node| node.size == width)
    }
}

#[allow(clippy::too_many_arguments)]
fn emit_x86_with_mask(
    address: u64,
    seq: &mut u64,
    dst: VarNode,
    mask: Option<VarNode>,
    zeroing: bool,
    elem_bytes: u8,
    op: Op,
    inputs: Vec<VarNode>,
    out: &mut Vec<ZirInsn>,
) {
    if let Some(mask) = mask {
        let tmp = next_temp(address, seq, dst.size);
        out.push(ZirInsn {
            address,
            op,
            output: Some(tmp.clone()),
            inputs,
            note: None,
        });
        out.push(ZirInsn {
            address,
            op: Op::Vector(VectorOp::SelectMask {
                bytes: elem_bytes,
                zeroing,
            }),
            output: Some(dst.clone()),
            inputs: if zeroing {
                vec![mask, tmp]
            } else {
                vec![mask, tmp, dst]
            },
            note: None,
        });
    } else {
        out.push(ZirInsn {
            address,
            op,
            output: Some(dst),
            inputs,
            note: None,
        });
    }
}
