use super::super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn try_lift(
    arch: Architecture,
    insn: &Instruction,
    mnem: &str,
    ops: &[&str],
    addr: u64,
    w: u16,
    seq: &mut u64,
    _last_cmp: &mut Option<CmpState>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> bool {
    match mnem {
        "ubfx" | "sbfx" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let dst_size = dst.size.max(1);
            let src = parse_atom(arch, ops[1]);
            let reg_bits = u64::from(dst_size) * 8;
            let lsb = immediate(ops[2]).unwrap_or(0).min(reg_bits - 1);
            let width = immediate(ops[3]).unwrap_or(1).clamp(1, reg_bits - lsb);
            if mnem == "sbfx" {
                let shl_amt = reg_bits - (lsb + width);
                let ashr_amt = reg_bits - width;
                let left = if shl_amt > 0 {
                    let t = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(shl_amt, dst_size)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                if ashr_amt > 0 {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::AShr,
                        output: Some(dst),
                        inputs: vec![left, VarNode::constant(ashr_amt, dst_size)],
                        note: None,
                    });
                } else {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![left],
                        note: None,
                    });
                }
            } else {
                let mask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let shifted = if lsb > 0 {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(lsb, w)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst),
                    inputs: vec![shifted, VarNode::constant(mask, w)],
                    note: None,
                });
            }
        }
        "bfi" | "bfxil" | "bfm" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let arg2 = immediate(ops[2]).unwrap_or(0);
            let arg3 = immediate(ops[3]).unwrap_or(1);
            let reg_bits = u64::from(dst.size.max(1)) * 8;
            let (is_bfi, lsb, width) = if mnem == "bfm" {
                if arg3 >= arg2 {
                    (false, arg2, (arg3 + 1 - arg2).clamp(1, 64))
                } else {
                    (
                        true,
                        (reg_bits - (arg2 % reg_bits)) % reg_bits,
                        (arg3 + 1).clamp(1, 64),
                    )
                }
            } else {
                (mnem == "bfi", arg2, arg3.clamp(1, 64))
            };
            let field_mask = if width >= 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let clear_mask = if is_bfi {
                !(field_mask.wrapping_shl(lsb as u32))
            } else {
                !field_mask
            };
            let cleared = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(cleared.clone()),
                inputs: vec![dst.clone(), VarNode::constant(clear_mask, dst.size)],
                note: None,
            });
            let positioned = if is_bfi {
                let masked_src = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked_src.clone()),
                    inputs: vec![src, VarNode::constant(field_mask, dst.size)],
                    note: None,
                });
                if lsb > 0 {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(t.clone()),
                        inputs: vec![masked_src, VarNode::constant(lsb, w)],
                        note: None,
                    });
                    t
                } else {
                    masked_src
                }
            } else {
                let shifted = if lsb > 0 {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(lsb, w)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                let t = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(t.clone()),
                    inputs: vec![shifted, VarNode::constant(field_mask, dst.size)],
                    note: None,
                });
                t
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![cleared, positioned],
                note: None,
            });
        }
        "extr" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rn = parse_atom(arch, ops[1]);
            let rm = parse_atom(arch, ops[2]);
            let bits = u64::from(dst.size) * 8;
            let lsb = immediate(ops[3]).unwrap_or(0) & (bits - 1);
            if lsb == 0 {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![rm],
                    note: None,
                });
            } else {
                let low = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::LShr,
                    output: Some(low.clone()),
                    inputs: vec![rm, VarNode::constant(lsb, dst.size)],
                    note: None,
                });
                let high = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(high.clone()),
                    inputs: vec![rn, VarNode::constant(bits - lsb, dst.size)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst),
                    inputs: vec![low, high],
                    note: None,
                });
            }
        }
        "sbfm" | "ubfm" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let dst_size = dst.size;
            let mut src = parse_atom(arch, ops[1]);
            let immr = immediate(ops[2]).unwrap_or(0);
            let imms = immediate(ops[3]).unwrap_or(0);
            let signed = mnem == "sbfm";
            let bits = u64::from(dst_size) * 8;
            if imms < immr {
                let lsb = bits.saturating_sub(immr) & (bits - 1);
                let width = imms + 1;
                if signed {
                    if matches!(width, 8 | 16 | 32) && width < bits {
                        let narrow_bytes = (width / 8) as u16;
                        let narrow = if src.size == narrow_bytes {
                            src
                        } else {
                            let t = next_temp(addr, seq, narrow_bytes);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Trunc,
                                output: Some(t.clone()),
                                inputs: vec![src],
                                note: None,
                            });
                            t
                        };
                        if lsb == 0 {
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::SExt,
                                output: Some(dst),
                                inputs: vec![narrow],
                                note: None,
                            });
                        } else {
                            let ext = next_temp(addr, seq, dst_size);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::SExt,
                                output: Some(ext.clone()),
                                inputs: vec![narrow],
                                note: None,
                            });
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Shl,
                                output: Some(dst),
                                inputs: vec![ext, VarNode::constant(lsb, dst_size)],
                                note: None,
                            });
                        }
                    } else if width < bits {
                        let ext_shift = bits - width;
                        let shl_t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(shl_t.clone()),
                            inputs: vec![src, VarNode::constant(ext_shift, dst_size)],
                            note: None,
                        });
                        if lsb == 0 {
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::AShr,
                                output: Some(dst),
                                inputs: vec![shl_t, VarNode::constant(ext_shift, dst_size)],
                                note: None,
                            });
                        } else {
                            let ext = next_temp(addr, seq, dst_size);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::AShr,
                                output: Some(ext.clone()),
                                inputs: vec![shl_t, VarNode::constant(ext_shift, dst_size)],
                                note: None,
                            });
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Shl,
                                output: Some(dst),
                                inputs: vec![ext, VarNode::constant(lsb, dst_size)],
                                note: None,
                            });
                        }
                    } else {
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(dst),
                            inputs: vec![src, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                    }
                } else if lsb + width >= bits {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(dst),
                        inputs: vec![src, VarNode::constant(lsb, dst_size)],
                        note: None,
                    });
                } else {
                    let mask = (1u64 << width) - 1;
                    let masked = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(masked.clone()),
                        inputs: vec![src, VarNode::constant(mask, dst_size)],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(dst),
                        inputs: vec![masked, VarNode::constant(lsb, dst_size)],
                        note: None,
                    });
                }
            } else if immr == 0 && matches!(imms, 7 | 15 | 31) && imms + 1 < bits {
                src.size = match imms {
                    7 => 1,
                    15 => 2,
                    _ => 4,
                };
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::SExt } else { Op::ZExt },
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
            } else if imms == bits - 1 {
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::AShr } else { Op::LShr },
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(immr, w)],
                    note: None,
                });
            } else if signed {
                let width = imms - immr + 1;
                let left_shift = bits - 1 - imms;
                let right_shift = bits - width;
                let shifted = if left_shift > 0 {
                    let t = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(left_shift, dst_size)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::AShr,
                    output: Some(dst),
                    inputs: vec![shifted, VarNode::constant(right_shift, dst_size)],
                    note: None,
                });
            } else {
                let width = imms - immr + 1;
                let mask = if width < 64 {
                    (1u64 << width) - 1
                } else {
                    u64::MAX
                };
                let shifted = if immr > 0 {
                    let t = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(immr, w)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst),
                    inputs: vec![shifted, VarNode::constant(mask, w)],
                    note: None,
                });
            }
        }
        "sxtw" | "sxth" | "sxtb" | "sext.w" | "uxtw" | "uxth" | "uxtb" | "cdqe" | "cwde" => {
            let (dst, mut src) = if ops.len() >= 2 {
                (parse_atom(arch, ops[0]), parse_atom(arch, ops[1]))
            } else {
                let reg = if mnem == "cdqe" {
                    VarNode::reg("rax", 8)
                } else {
                    VarNode::reg("eax", 4)
                };
                (reg.clone(), reg)
            };
            let narrow_size = match mnem {
                "sxtb" | "uxtb" => 1,
                "sxth" | "uxth" | "cwde" => 2,
                _ => 4,
            };
            let op = if mnem.starts_with('u') {
                Op::ZExt
            } else {
                Op::SExt
            };
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && ops.len() >= 3 {
                let modifier = ops[2].to_ascii_lowercase();
                let Some(rotated) =
                    arm64_flags::modified(src, dst.size, Some(&modifier), addr, seq, out)
                else {
                    out.push(unimplemented(insn));
                    return true;
                };
                let truncated = next_temp(addr, seq, narrow_size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Trunc,
                    output: Some(truncated.clone()),
                    inputs: vec![rotated],
                    note: None,
                });
                src = truncated;
            } else {
                src.size = narrow_size;
            }
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "div" | "idiv"
            if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops.len() == 1 =>
        {
            x86_flags::lift_divide(arch, insn, ops[0], frame, seq, out);
        }
        "cwd" | "cdq" | "cqo" => {
            let (dst, src, shift) = match mnem {
                "cqo" => ("rdx", "rax", 63),
                "cdq" => ("edx", "eax", 31),
                _ => ("dx", "ax", 15),
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::AShr,
                output: Some(parse_atom(arch, dst)),
                inputs: vec![parse_atom(arch, src), VarNode::constant(shift, 4)],
                note: None,
            });
        }
        "cset" | "csetm" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let suffix = ops[1].to_ascii_lowercase();
            let Some(cond) = arm64_flags::condition(&suffix, addr, seq, out) else {
                return true;
            };
            let true_val = if mnem == "csetm" { u64::MAX } else { 1 };
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![
                    cond,
                    VarNode::constant(true_val, w),
                    VarNode::constant(0, w),
                ],
                note: None,
            });
        }
        "csel" | "csinc" | "csinv" | "csneg" | "fcsel" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rn = parse_atom(arch, ops[1]);
            let rm = parse_atom(arch, ops[2]);
            let alt = match mnem {
                "csinc" => {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(t.clone()),
                        inputs: vec![rm, VarNode::constant(1, dst.size)],
                        note: None,
                    });
                    t
                }
                "csinv" => {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Not,
                        output: Some(t.clone()),
                        inputs: vec![rm],
                        note: None,
                    });
                    t
                }
                "csneg" => {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(t.clone()),
                        inputs: vec![rm],
                        note: None,
                    });
                    t
                }
                _ => rm,
            };
            let suffix = ops[3].to_ascii_lowercase();
            let Some(cond) = arm64_flags::condition(&suffix, addr, seq, out) else {
                return true;
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![cond, rn, alt],
                note: None,
            });
        }
        m if m.starts_with("cmov") && ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let src = if ops[1].contains('[') {
                let (addr_n, _) =
                    mem_expr_ir(arch, addr, seq, ops[1], insn.data_target, frame, out);
                let tmp = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(tmp.clone()),
                    inputs: vec![addr_n],
                    note: None,
                });
                tmp
            } else {
                parse_atom(arch, ops[1])
            };
            let suffix = m.strip_prefix("cmov").unwrap_or("");
            let Some(kind) = crate::x86::Condition::from_suffix(suffix) else {
                out.push(unimplemented(insn));
                return true;
            };
            let cond = x86_flags::emit_condition(kind, addr, seq, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst.clone()),
                inputs: vec![cond, src, dst],
                note: None,
            });
        }
        m if m.starts_with("set") && ops.len() == 1 && !matches!(m, "setend") => {
            let suffix = m.strip_prefix("set").unwrap_or("");
            let Some(kind) = crate::x86::Condition::from_suffix(suffix) else {
                out.push(unimplemented(insn));
                return true;
            };
            let cond = x86_flags::emit_condition(kind, addr, seq, out);
            if ops[0].contains('[') {
                let (dst, _) = mem_expr_ir(arch, addr, seq, ops[0], insn.data_target, frame, out);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![dst, cond],
                    note: None,
                });
                return true;
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(parse_atom(arch, ops[0])),
                inputs: vec![cond],
                note: None,
            });
        }
        _ => return false,
    }
    true
}
