#![forbid(unsafe_code)]

use crate::frame::Frame;
use crate::ir::{Op, Space, VarNode, ZirInsn};
use crate::lift::{
    emit_address_calc, eval_operand, next_temp, parse_atom, parse_fp_atom, return_reg, word_bytes,
};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::Architecture;

pub(super) fn arm_multiple_transfer(
    arch: Architecture,
    insn: &Instruction,
    mnemonic: &str,
    operands: &[&str],
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> Option<()> {
    let (operation, mode) = mnemonic.split_at_checked(3)?;
    let load = match operation {
        "ldm" => true,
        "stm" => false,
        _ => return None,
    };
    let [base, list] = operands else {
        return None;
    };
    let writeback = base.ends_with('!');
    let base = zeus_core::arch::arm32_register(base.trim_end_matches('!'));
    let register_number = |name: &str| match name {
        "sp" => Some(13),
        "lr" => Some(14),
        name => name
            .strip_prefix('r')?
            .parse::<u8>()
            .ok()
            .filter(|&reg| reg < 13),
    };
    register_number(&base)?;
    let mut registers = list
        .strip_prefix('{')?
        .strip_suffix('}')?
        .split(',')
        .map(|name| {
            let name = zeus_core::arch::arm32_register(name);
            Some((register_number(&name)?, name))
        })
        .collect::<Option<Vec<_>>>()?;
    registers.sort_unstable();
    if registers.windows(2).any(|pair| pair[0].0 == pair[1].0)
        || registers
            .iter()
            .any(|(_, name)| name == "sp" || (writeback && name == &base))
    {
        return None;
    }
    let bytes = registers.len() as i64 * 4;
    let (first_offset, delta) = match mode {
        "" | "ia" => (0, bytes),
        "ib" => (4, bytes),
        "da" => (4 - bytes, -bytes),
        "db" => (-bytes, -bytes),
        _ => return None,
    };
    // Calculate all addresses before an LDM can change the base register.
    let address = insn.address;
    let locations: Vec<_> = (0..registers.len())
        .map(|slot| {
            emit_address_calc(
                arch,
                address,
                seq,
                &base,
                first_offset + slot as i64 * 4,
                out,
            )
        })
        .collect();
    for ((_, name), location) in registers.into_iter().zip(locations) {
        let register = parse_atom(arch, &name);
        let (op, output, inputs) = if load {
            (Op::Load, Some(register), vec![location])
        } else {
            (Op::Store, None, vec![location, register])
        };
        out.push(ZirInsn {
            address,
            op,
            output,
            inputs,
            note: None,
        });
    }
    if writeback {
        let updated = emit_address_calc(arch, address, seq, &base, delta, out);
        out.push(ZirInsn {
            address,
            op: Op::Copy,
            output: Some(parse_atom(arch, &base)),
            inputs: vec![updated],
            note: None,
        });
    }
    Some(())
}

pub(super) fn canonical_riscv_reg(lower: &str) -> Option<&'static str> {
    Some(match lower {
        "ft0" => "f0",
        "ft1" => "f1",
        "ft2" => "f2",
        "ft3" => "f3",
        "ft4" => "f4",
        "ft5" => "f5",
        "ft6" => "f6",
        "ft7" => "f7",
        "fs0" => "f8",
        "fs1" => "f9",
        "fa0" => "f10",
        "fa1" => "f11",
        "fa2" => "f12",
        "fa3" => "f13",
        "fa4" => "f14",
        "fa5" => "f15",
        "fa6" => "f16",
        "fa7" => "f17",
        "fs2" => "f18",
        "fs3" => "f19",
        "fs4" => "f20",
        "fs5" => "f21",
        "fs6" => "f22",
        "fs7" => "f23",
        "fs8" => "f24",
        "fs9" => "f25",
        "fs10" => "f26",
        "fs11" => "f27",
        "ft8" => "f28",
        "ft9" => "f29",
        "ft10" => "f30",
        "ft11" => "f31",
        _ => return None,
    })
}

pub(super) fn riscv_reg_bytes(lower: &str) -> Option<u16> {
    if let Some(rest) = lower.strip_prefix('v')
        && rest.parse::<u8>().is_ok_and(|n| n < 32)
    {
        return Some(64);
    }
    if canonical_riscv_reg(lower).is_some()
        || (lower.starts_with('f') && lower[1..].parse::<u8>().is_ok_and(|n| n < 32))
    {
        return Some(8);
    }
    None
}

pub(super) fn is_thumb_it_mnemonic(mnem: &str) -> bool {
    mnem.starts_with("it")
        && (2..=5).contains(&mnem.len())
        && mnem.as_bytes()[2..].iter().all(|&b| b == b't' || b == b'e')
}

pub(super) fn parse_arm_cond_mnemonic(mnem: &str) -> Option<(String, &str)> {
    const CONDS: [&str; 16] = [
        "eq", "ne", "cs", "hs", "cc", "lo", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt",
        "le",
    ];
    let (head, dot_tail) = mnem
        .split_once('.')
        .map_or((mnem, ""), |(h, _)| (h, &mnem[h.len()..]));
    if head.len() < 4 {
        return None;
    }
    let (base, suf) = head.split_at(head.len() - 2);
    if !CONDS.contains(&suf) {
        return None;
    }
    let is_vfp = matches!(
        base,
        "vmov"
            | "vadd"
            | "vsub"
            | "vmul"
            | "vdiv"
            | "vmla"
            | "vmls"
            | "vnmla"
            | "vnmls"
            | "vnmul"
            | "vfma"
            | "vfms"
            | "vfnma"
            | "vfnms"
            | "vabs"
            | "vneg"
            | "vsqrt"
            | "vcmp"
            | "vcmpe"
            | "vcvt"
            | "vcvtr"
            | "vldr"
            | "vstr"
            | "vpush"
            | "vpop"
            | "vldm"
            | "vldmia"
            | "vldmdb"
            | "vstm"
            | "vstmia"
            | "vstmdb"
            | "vmrs"
            | "vmsr"
    );
    let is_core = dot_tail.is_empty()
        && matches!(
            base,
            "add"
                | "adds"
                | "sub"
                | "subs"
                | "mov"
                | "movs"
                | "movw"
                | "movt"
                | "and"
                | "ands"
                | "orr"
                | "orrs"
                | "eor"
                | "eors"
                | "lsl"
                | "lsls"
                | "lsr"
                | "lsrs"
                | "asr"
                | "asrs"
                | "mvn"
                | "mvns"
                | "rsb"
                | "rsbs"
                | "adc"
                | "adcs"
                | "sbc"
                | "sbcs"
                | "bic"
                | "bics"
                | "orn"
                | "orns"
                | "mul"
                | "muls"
                | "umull"
                | "smull"
                | "mla"
                | "mls"
                | "sdiv"
                | "udiv"
                | "clz"
                | "rbit"
                | "rev"
                | "rev16"
                | "revsh"
                | "mrc"
                | "mcr"
                | "mrs"
                | "msr"
                | "ubfx"
                | "sbfx"
                | "bfi"
                | "bfc"
                | "svc"
                | "nop"
                | "yield"
                | "wfe"
                | "wfi"
                | "sev"
                | "uxtb"
                | "uxth"
                | "uxtab"
                | "uxtah"
                | "sxtb"
                | "sxth"
                | "sxtab"
                | "sxtah"
                | "cmp"
                | "cmn"
                | "tst"
                | "teq"
                | "bx"
                | "bxj"
                | "bl"
                | "blx"
                | "ldr"
                | "ldrb"
                | "ldrh"
                | "ldrsb"
                | "ldrsh"
                | "str"
                | "strb"
                | "strh"
        );
    if is_vfp || is_core {
        Some((format!("{base}{dot_tail}"), suf))
    } else {
        None
    }
}

pub(super) fn emit_thumb_predicated(
    addr: u64,
    cond_var: VarNode,
    inner_insns: Vec<ZirInsn>,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    let has_effect = inner_insns.iter().any(|i| {
        matches!(
            i.op,
            Op::Store
                | Op::Branch
                | Op::CBranch
                | Op::BranchInd
                | Op::Call
                | Op::CallInd
                | Op::Return
                | Op::CallOther
        )
    });

    if has_effect {
        let not_cond = next_temp(addr, seq, 1);
        out.push(ZirInsn {
            address: addr,
            op: Op::Eq,
            output: Some(not_cond.clone()),
            inputs: vec![cond_var, VarNode::constant(0, 1)],
            note: None,
        });
        let key = (addr << 16) ^ *seq ^ 0xA500;
        *seq += 1;
        out.push(ZirInsn {
            address: addr,
            op: Op::CBranch,
            output: None,
            inputs: vec![not_cond, VarNode::constant(key, 8)],
            note: Some(format!("__sleigh_lcbr:{key}")),
        });
        out.extend(inner_insns);
        out.push(ZirInsn {
            address: addr,
            op: Op::Nop,
            output: None,
            inputs: Vec::new(),
            note: Some(format!("__sleigh_label:{key}")),
        });
        return;
    }

    for mut insn in inner_insns {
        if let Some(dst) = insn.output.clone()
            && dst.space == Space::Register
        {
            let tmp = next_temp(addr, seq, dst.size);
            insn.output = Some(tmp.clone());
            out.push(insn);
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst.clone()),
                inputs: vec![cond_var.clone(), tmp, dst],
                note: None,
            });
        } else {
            out.push(insn);
        }
    }
}

pub(super) fn try_lift_arch_ext(
    arch: Architecture,
    insn: &Instruction,
    mnem: &str,
    ops: &[&str],
    seq: &mut u64,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let addr = insn.address;
    let w = word_bytes(arch);

    // Thumb-2 & ARM extensions
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        match mnem {
            "bfc" if ops.len() >= 3 => {
                let dst = parse_atom(arch, ops[0]);
                let lsb = zeus_arch::decode::immediate(ops[1]).unwrap_or(0);
                let width = zeus_arch::decode::immediate(ops[2])
                    .unwrap_or(1)
                    .clamp(1, 32);
                let field_mask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let clear_mask = !(field_mask.wrapping_shl(lsb as u32));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst.clone()),
                    inputs: vec![dst, VarNode::constant(clear_mask, 4)],
                    note: None,
                });
                return true;
            }
            "mrs" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let sys = format!("sysreg_{}", ops[1].trim().to_ascii_lowercase());
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::reg(sys, 4)],
                    note: None,
                });
                return true;
            }
            "msr" if ops.len() >= 2 => {
                let sys = format!("sysreg_{}", ops[0].trim().to_ascii_lowercase());
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg(sys, 4)),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "cpsid" | "cpsie" => {
                let cur = VarNode::reg("sysreg_primask", 4);
                let val = if mnem == "cpsid" {
                    let t = next_temp(addr, seq, 4);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(t.clone()),
                        inputs: vec![cur.clone(), VarNode::constant(1, 4)],
                        note: None,
                    });
                    t
                } else {
                    let t = next_temp(addr, seq, 4);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(t.clone()),
                        inputs: vec![cur.clone(), VarNode::constant(!1u64 & 0xFFFF_FFFF, 4)],
                        note: None,
                    });
                    t
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(cur),
                    inputs: vec![val],
                    note: None,
                });
                return true;
            }
            "svc" => {
                let imm = ops
                    .first()
                    .and_then(|o| zeus_arch::decode::immediate(o))
                    .unwrap_or(0);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![VarNode::constant(imm, 4)],
                    note: Some("pcodeop:arm_svc".into()),
                });
                return true;
            }
            "clz" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(dst),
                    inputs: vec![src],
                    note: Some("pcodeop:lzcount".into()),
                });
                return true;
            }
            "rbit" | "rev" | "rev16" | "revsh" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(dst),
                    inputs: vec![src],
                    note: Some(format!("pcodeop:arm_{mnem}")),
                });
                return true;
            }
            "uxtab" | "uxtah" | "sxtab" | "sxtah" if ops.len() >= 3 => {
                let dst = parse_atom(arch, ops[0]);
                let rn = parse_atom(arch, ops[1]);
                let mut rm = parse_atom(arch, ops[2]);
                if let Some(rot_tok) = ops.get(3) {
                    let lower = rot_tok.trim().to_ascii_lowercase();
                    if let Some(rest) = lower.strip_prefix("ror")
                        && let Some(amt) = zeus_arch::decode::immediate(rest.trim())
                    {
                        let amt = amt % 32;
                        if amt != 0 {
                            let hi = next_temp(addr, seq, 4);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::LShr,
                                output: Some(hi.clone()),
                                inputs: vec![rm.clone(), VarNode::constant(amt, 4)],
                                note: None,
                            });
                            let lo = next_temp(addr, seq, 4);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Shl,
                                output: Some(lo.clone()),
                                inputs: vec![rm, VarNode::constant(32 - amt, 4)],
                                note: None,
                            });
                            let rot = next_temp(addr, seq, 4);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Or,
                                output: Some(rot.clone()),
                                inputs: vec![hi, lo],
                                note: None,
                            });
                            rm = rot;
                        }
                    }
                }
                let narrow = if mnem.ends_with('b') { 1 } else { 2 };
                let t_trunc = next_temp(addr, seq, narrow);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Trunc,
                    output: Some(t_trunc.clone()),
                    inputs: vec![rm],
                    note: None,
                });
                let ext_op = if mnem.starts_with('u') {
                    Op::ZExt
                } else {
                    Op::SExt
                };
                let t_ext = next_temp(addr, seq, 4);
                out.push(ZirInsn {
                    address: addr,
                    op: ext_op,
                    output: Some(t_ext.clone()),
                    inputs: vec![t_trunc],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(dst),
                    inputs: vec![rn, t_ext],
                    note: None,
                });
                return true;
            }
            "mrc" | "mcr" if ops.len() >= 6 => {
                let cp = ops[0]
                    .trim()
                    .trim_start_matches('p')
                    .parse::<u64>()
                    .unwrap_or(15)
                    & 0xF;
                let opc1 = zeus_arch::decode::immediate(ops[1]).unwrap_or(0) & 7;
                let rt = parse_atom(arch, ops[2]);
                let crn = ops[3]
                    .trim()
                    .trim_start_matches('c')
                    .parse::<u64>()
                    .unwrap_or(0)
                    & 0xF;
                let crm = ops[4]
                    .trim()
                    .trim_start_matches('c')
                    .parse::<u64>()
                    .unwrap_or(0)
                    & 0xF;
                let opc2 = zeus_arch::decode::immediate(ops[5]).unwrap_or(0) & 7;
                let key = (cp << 16) | (opc1 << 12) | (crn << 8) | (crm << 4) | opc2;
                if mnem == "mrc" {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CallOther,
                        output: Some(rt),
                        inputs: vec![VarNode::constant(key, 4)],
                        note: Some("pcodeop:arm_mrc".into()),
                    });
                } else {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CallOther,
                        output: None,
                        inputs: vec![VarNode::constant(key, 4), rt],
                        note: Some("pcodeop:arm_mcr".into()),
                    });
                }
                return true;
            }
            "wfi" | "wfe" => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some("hint:wfi".into()),
                });
                return true;
            }
            "dsb" | "dmb" | "isb" | "setend" | "sev" | "yield" => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: None,
                });
                return true;
            }
            "tbb" | "tbh" if !ops.is_empty() => {
                let inner = insn
                    .operands
                    .trim()
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                let parts: Vec<&str> = inner.split(',').map(str::trim).collect();
                if parts.len() >= 2 {
                    let base = if parts[0].eq_ignore_ascii_case("pc") {
                        VarNode::constant(addr.wrapping_add(4), 4)
                    } else {
                        parse_atom(arch, parts[0])
                    };
                    let idx = parse_atom(arch, parts[1]);
                    let scaled = if mnem == "tbh" {
                        let t = next_temp(addr, seq, 4);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![idx, VarNode::constant(1, 4)],
                            note: None,
                        });
                        t
                    } else {
                        idx
                    };
                    let entry_ptr = next_temp(addr, seq, 4);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(entry_ptr.clone()),
                        inputs: vec![base, scaled],
                        note: None,
                    });
                    let entry_val = next_temp(addr, seq, if mnem == "tbh" { 2 } else { 1 });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Load,
                        output: Some(entry_val.clone()),
                        inputs: vec![entry_ptr],
                        note: None,
                    });
                    let entry_z = next_temp(addr, seq, 4);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::ZExt,
                        output: Some(entry_z.clone()),
                        inputs: vec![entry_val],
                        note: None,
                    });
                    let delta = next_temp(addr, seq, 4);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(delta.clone()),
                        inputs: vec![entry_z, VarNode::constant(1, 4)],
                        note: None,
                    });
                    let target = next_temp(addr, seq, 4);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(target.clone()),
                        inputs: vec![VarNode::constant(addr.wrapping_add(4), 4), delta],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::BranchInd,
                        output: None,
                        inputs: vec![target],
                        note: Some(insn.operands.clone()),
                    });
                    return true;
                }
            }
            _ => {}
        }
    }

    // MIPS CP0 & bit manipulation extensions
    if matches!(arch, Architecture::Mips32 | Architecture::Mips64) {
        match mnem {
            "mfc0" | "dmfc0" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let sel = ops
                    .get(2)
                    .and_then(|s| zeus_arch::decode::immediate(s))
                    .unwrap_or(0);
                let cp0_reg = format!("cp0_{}_{sel}", ops[1].trim().trim_start_matches('$'));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::reg(cp0_reg, w)],
                    note: None,
                });
                return true;
            }
            "mtc0" | "dmtc0" if ops.len() >= 2 => {
                let src = parse_atom(arch, ops[0]);
                let sel = ops
                    .get(2)
                    .and_then(|s| zeus_arch::decode::immediate(s))
                    .unwrap_or(0);
                let cp0_reg = format!("cp0_{}_{sel}", ops[1].trim().trim_start_matches('$'));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg(cp0_reg, w)),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "syscall" | "break" | "tlbr" | "tlbwi" | "tlbwr" | "tlbp" => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("pcodeop:mips_{mnem}")),
                });
                return true;
            }
            "sync" | "wait" | "pref" | "cache" => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: None,
                });
                return true;
            }
            "seb" | "seh" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let mut src = parse_atom(arch, ops[1]);
                src.size = if mnem == "seb" { 1 } else { 2 };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "seb" | "seh" | "zeb" | "zeh" if ops.len() == 1 => {
                let dst = parse_atom(arch, ops[0]);
                let mut src = dst.clone();
                src.size = if mnem.ends_with('b') { 1 } else { 2 };
                let op = if mnem.starts_with('z') {
                    Op::ZExt
                } else {
                    Op::SExt
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "save" => {
                let framesize = ops
                    .last()
                    .and_then(|s| zeus_arch::decode::signed_immediate(s))
                    .unwrap_or(0);
                let sp = VarNode::reg("sp", w);
                let mut cur_off = 0i64;
                for reg_s in ops.iter().take(ops.len().saturating_sub(1)) {
                    let r = reg_s.trim();
                    if r.is_empty() || !r.starts_with('$') {
                        continue;
                    }
                    cur_off -= i64::from(w);
                    let slot = frame
                        .relative_offset(arch, "$sp", cur_off)
                        .map_or_else(|| sp.clone(), |o| VarNode::stack(o, w));
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Store,
                        output: None,
                        inputs: vec![slot, parse_atom(arch, r)],
                        note: None,
                    });
                }
                if framesize > 0 {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Sub,
                        output: Some(sp.clone()),
                        inputs: vec![sp, VarNode::constant(framesize as u64, w)],
                        note: None,
                    });
                }
                return true;
            }
            "restore" => {
                let framesize = ops
                    .last()
                    .and_then(|s| zeus_arch::decode::signed_immediate(s))
                    .unwrap_or(0);
                let sp = VarNode::reg("sp", w);
                if framesize > 0 {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(sp.clone()),
                        inputs: vec![sp.clone(), VarNode::constant(framesize as u64, w)],
                        note: None,
                    });
                }
                let mut cur_off = framesize;
                for reg_s in ops.iter().take(ops.len().saturating_sub(1)) {
                    let r = reg_s.trim();
                    if r.is_empty() || !r.starts_with('$') {
                        continue;
                    }
                    cur_off -= i64::from(w);
                    let slot = frame
                        .relative_offset(arch, "$sp", cur_off)
                        .map_or_else(|| sp.clone(), |o| VarNode::stack(o, w));
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Load,
                        output: Some(parse_atom(arch, r)),
                        inputs: vec![slot],
                        note: None,
                    });
                }
                if insn.flow == Flow::Return {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Return,
                        output: None,
                        inputs: vec![return_reg(arch)],
                        note: None,
                    });
                }
                return true;
            }
            "li" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "move" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                if dst.space == crate::ir::Space::Constant {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Nop,
                        output: None,
                        inputs: Vec::new(),
                        note: None,
                    });
                } else {
                    let src = parse_atom(arch, ops[1]);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![src],
                        note: None,
                    });
                }
                return true;
            }
            "jalx" => {
                if let Some(target) = insn.target {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Call,
                        output: Some(return_reg(arch)),
                        inputs: vec![VarNode::constant(target, w)],
                        note: None,
                    });
                } else {
                    let target_var = ops
                        .first()
                        .map(|op| {
                            eval_operand(arch, addr, seq, op, insn.data_target, w, frame, out)
                        })
                        .unwrap_or_else(|| VarNode::reg("t9", w));
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CallInd,
                        output: Some(return_reg(arch)),
                        inputs: vec![target_var],
                        note: None,
                    });
                }
                return true;
            }
            "jrc" => {
                if insn.flow == Flow::Return || ops.first().is_some_and(|op| op.trim() == "$ra") {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Return,
                        output: None,
                        inputs: vec![return_reg(arch)],
                        note: None,
                    });
                } else {
                    let target_var = ops
                        .first()
                        .map(|op| {
                            eval_operand(arch, addr, seq, op, insn.data_target, w, frame, out)
                        })
                        .unwrap_or_else(|| VarNode::reg("target", w));
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::BranchInd,
                        output: None,
                        inputs: vec![target_var],
                        note: Some(insn.operands.clone()),
                    });
                }
                return true;
            }
            "jalrc" => {
                let target_op = ops.last().copied().unwrap_or("$t9");
                let target_var =
                    eval_operand(arch, addr, seq, target_op, insn.data_target, w, frame, out);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: None,
                });
                return true;
            }
            "cmpi" | "cmp" if ops.len() >= 2 => {
                let lhs = parse_atom(arch, ops[0]);
                let rhs = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Xor,
                    output: Some(VarNode::reg("t8", w)),
                    inputs: vec![lhs, rhs],
                    note: None,
                });
                return true;
            }
            "slti" | "sltiu" | "slt" | "sltu" if ops.len() == 2 => {
                let lhs = parse_atom(arch, ops[0]);
                let rhs = parse_atom(arch, ops[1]);
                let op = if mnem.ends_with('u') {
                    Op::ULt
                } else {
                    Op::SLt
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(VarNode::reg("t8", w)),
                    inputs: vec![lhs, rhs],
                    note: None,
                });
                return true;
            }
            "neg" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Neg,
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "not" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Not,
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
            "and" | "or" | "xor" if ops.len() == 2 => {
                let dst = parse_atom(arch, ops[0]);
                let rhs = parse_atom(arch, ops[1]);
                let op = match mnem {
                    "and" => Op::And,
                    "or" => Op::Or,
                    _ => Op::Xor,
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst.clone()),
                    inputs: vec![dst, rhs],
                    note: None,
                });
                return true;
            }
            "addiu"
                if ops.len() == 3
                    && ops[1].trim() == "$pc"
                    && let Some(dt) = insn.data_target =>
            {
                let dst = parse_atom(arch, ops[0]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::constant(dt, w)],
                    note: None,
                });
                return true;
            }
            "sllv" | "srlv" | "srav" if ops.len() == 2 => {
                let dst = parse_atom(arch, ops[0]);
                let amt = parse_atom(arch, ops[1]);
                let op = match mnem {
                    "sllv" => Op::Shl,
                    "srlv" => Op::LShr,
                    _ => Op::AShr,
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst.clone()),
                    inputs: vec![dst, amt],
                    note: None,
                });
                return true;
            }
            "wsbh" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                let t_lo = next_temp(addr, seq, 4);
                let t_hi = next_temp(addr, seq, 4);
                let s_lo = next_temp(addr, seq, 4);
                let s_hi = next_temp(addr, seq, 4);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(t_lo.clone()),
                    inputs: vec![src.clone(), VarNode::constant(0x00FF_00FF, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(s_lo.clone()),
                    inputs: vec![t_lo, VarNode::constant(8, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::LShr,
                    output: Some(t_hi.clone()),
                    inputs: vec![src, VarNode::constant(8, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(s_hi.clone()),
                    inputs: vec![t_hi, VarNode::constant(0x00FF_00FF, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst),
                    inputs: vec![s_lo, s_hi],
                    note: None,
                });
                return true;
            }
            "ext" if ops.len() >= 4 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                let pos = zeus_arch::decode::immediate(ops[2]).unwrap_or(0);
                let sz = zeus_arch::decode::immediate(ops[3])
                    .unwrap_or(1)
                    .clamp(1, 32);
                let mask = if sz >= 64 { u64::MAX } else { (1u64 << sz) - 1 };
                let shifted = if pos > 0 {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(pos, w)],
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
                return true;
            }
            "ins" if ops.len() >= 4 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                let pos = zeus_arch::decode::immediate(ops[2]).unwrap_or(0);
                let sz = zeus_arch::decode::immediate(ops[3])
                    .unwrap_or(1)
                    .clamp(1, 32);
                let mask = if sz >= 64 { u64::MAX } else { (1u64 << sz) - 1 };
                let clear_mask = !(mask.wrapping_shl(pos as u32));
                let cleared = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(cleared.clone()),
                    inputs: vec![dst.clone(), VarNode::constant(clear_mask, dst.size)],
                    note: None,
                });
                let masked_src = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked_src.clone()),
                    inputs: vec![src, VarNode::constant(mask, dst.size)],
                    note: None,
                });
                let shifted = if pos > 0 {
                    let t = next_temp(addr, seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(t.clone()),
                        inputs: vec![masked_src, VarNode::constant(pos, w)],
                        note: None,
                    });
                    t
                } else {
                    masked_src
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst),
                    inputs: vec![cleared, shifted],
                    note: None,
                });
                return true;
            }
            "clz" | "clo" if ops.len() >= 2 => {
                let dst = parse_atom(arch, ops[0]);
                let src = parse_atom(arch, ops[1]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(dst),
                    inputs: vec![src],
                    note: Some(format!("pcodeop:mips_{mnem}")),
                });
                return true;
            }
            _ => {}
        }
    }

    // RISC-V RV64GC + V extensions
    if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
        return try_lift_riscv_ext(arch, insn, mnem, ops, seq, frame, out);
    }

    false
}

fn parse_rv_vtype_sew_lmul(ops: &[&str]) -> (u64, u64) {
    let mut sew = 4u64;
    let mut lmul_x8 = 8u64;
    for op in ops {
        match op.trim() {
            "e8" => sew = 1,
            "e16" => sew = 2,
            "e32" => sew = 4,
            "e64" => sew = 8,
            "mf8" => lmul_x8 = 1,
            "mf4" => lmul_x8 = 2,
            "mf2" => lmul_x8 = 4,
            "m1" => lmul_x8 = 8,
            "m2" => lmul_x8 = 16,
            "m4" => lmul_x8 = 32,
            "m8" => lmul_x8 = 64,
            _ => {}
        }
    }
    (sew, lmul_x8)
}

fn parse_rv_paren_addr(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    op: &str,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let trimmed = op.trim();
    if let Some((off_str, reg_str)) = trimmed.strip_suffix(')').and_then(|s| s.split_once('(')) {
        let base = parse_atom(arch, reg_str.trim());
        let off = if off_str.trim().is_empty() {
            0
        } else {
            zeus_arch::decode::signed_immediate(off_str.trim()).unwrap_or(0)
        };
        if let Some(rel) = frame.relative_offset(arch, reg_str.trim(), off) {
            return VarNode::stack(rel, word_bytes(arch));
        }
        if off == 0 {
            return base;
        }
        let t = next_temp(addr, seq, word_bytes(arch));
        out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(t.clone()),
            inputs: vec![base, VarNode::constant(off as u64, word_bytes(arch))],
            note: None,
        });
        return t;
    }
    eval_operand(arch, addr, seq, trimmed, None, word_bytes(arch), frame, out)
}

fn try_lift_riscv_ext(
    arch: Architecture,
    insn: &Instruction,
    mnem: &str,
    ops: &[&str],
    seq: &mut u64,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let addr = insn.address;
    let w = word_bytes(arch);

    match mnem {
        "wfi" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: Vec::new(),
                note: Some("hint:wfi".into()),
            });
            return true;
        }
        "fence" | "fence.i" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(crate::ir::AtomicOp::Fence),
                output: None,
                inputs: Vec::new(),
                note: Some(mnem.to_owned()),
            });
            return true;
        }
        "ecall" | "ebreak" | "c.ebreak" => {
            let name = if mnem == "ecall" {
                "pcodeop:rv_ecall"
            } else {
                "pcodeop:rv_ebreak"
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: Vec::new(),
                note: Some(name.into()),
            });
            return true;
        }
        "c.mv" | "c.li" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
            return true;
        }
        "c.lui" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let imm = parse_atom(arch, ops[1]);
            // raki decodes C.LUI immediates already shifted into bits [17:12] and sign-extended,
            // whereas unshifted assembly syntax passes a non-zero 6-bit signed immediate (-32..=31).
            let raw = imm.offset as i64;
            let val = if (raw & 0xFFF) == 0 && raw != 0 {
                i64::from(raw as i32) as u64
            } else {
                i64::from(((raw as u32) << 12) as i32) as u64
            };
            let masked = if w == 4 { val & 0xFFFF_FFFF } else { val };
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![VarNode::constant(masked, w)],
                note: None,
            });
            return true;
        }
        "c.addi16sp" if ops.len() >= 2 => {
            let sp = VarNode::reg("sp", w);
            let imm_str = if ops.len() >= 3 { ops[2] } else { ops[1] };
            let imm = parse_atom(arch, imm_str);
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(sp.clone()),
                inputs: vec![sp, imm],
                note: None,
            });
            return true;
        }
        "c.addi4spn" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let sp = VarNode::reg("sp", w);
            let imm = parse_atom(arch, ops[2]);
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(dst),
                inputs: vec![sp, imm],
                note: None,
            });
            return true;
        }
        "czero.eqz" | "czero.nez" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let val = parse_atom(arch, ops[1]);
            let test = parse_atom(arch, ops[2]);
            let cond = next_temp(addr, seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: if mnem == "czero.eqz" { Op::Eq } else { Op::Ne },
                output: Some(cond.clone()),
                inputs: vec![test, VarNode::constant(0, w)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![cond, VarNode::constant(0, w), val],
                note: None,
            });
            return true;
        }
        "slliw" | "srliw" | "sraiw" | "sllw" | "srlw" | "sraw" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let mut lhs = parse_atom(arch, ops[1]);
            lhs.size = 4;
            let rhs_raw = parse_atom(arch, ops[2]);
            let shamt = if rhs_raw.space == Space::Constant {
                VarNode::constant(rhs_raw.offset & 0x1F, 4)
            } else {
                let mut r4 = rhs_raw;
                r4.size = 4;
                let masked = next_temp(addr, seq, 4);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked.clone()),
                    inputs: vec![r4, VarNode::constant(0x1F, 4)],
                    note: None,
                });
                masked
            };
            let op = match mnem {
                "slliw" | "sllw" => Op::Shl,
                "srliw" | "srlw" => Op::LShr,
                _ => Op::AShr,
            };
            let tmp = next_temp(addr, seq, 4);
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(tmp.clone()),
                inputs: vec![lhs, shamt],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: if w == 8 { Op::SExt } else { Op::Copy },
                output: Some(dst),
                inputs: vec![tmp],
                note: None,
            });
            return true;
        }
        "min" | "minu" | "max" | "maxu" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = parse_atom(arch, ops[1]);
            let rhs = parse_atom(arch, ops[2]);
            let cond = next_temp(addr, seq, 1);
            let (cmp_op, c_a, c_b) = match mnem {
                "min" => (Op::SLt, lhs.clone(), rhs.clone()),
                "minu" => (Op::ULt, lhs.clone(), rhs.clone()),
                "max" => (Op::SLt, rhs.clone(), lhs.clone()),
                _ => (Op::ULt, rhs.clone(), lhs.clone()),
            };
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![c_a, c_b],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![cond, lhs, rhs],
                note: None,
            });
            return true;
        }
        "andn" | "orn" | "xnor" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = parse_atom(arch, ops[1]);
            let rhs = parse_atom(arch, ops[2]);
            let nr = next_temp(addr, seq, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(nr.clone()),
                inputs: vec![rhs],
                note: None,
            });
            let op = match mnem {
                "andn" => Op::And,
                "orn" => Op::Or,
                _ => Op::Xor,
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![lhs, nr],
                note: None,
            });
            return true;
        }
        "zext.b" | "sext.b" | "sext.h" | "zext.h" | "zext.w" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let mut src = parse_atom(arch, ops[1]);
            let (sz, op) = match mnem {
                "zext.b" => (1, Op::ZExt),
                "sext.b" => (1, Op::SExt),
                "sext.h" => (2, Op::SExt),
                "zext.w" => (4, Op::ZExt),
                _ => (2, Op::ZExt),
            };
            src.size = sz;
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
            return true;
        }
        "bset" | "bseti" | "bclr" | "bclri" | "binv" | "binvi" | "bext" | "bexti"
            if ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let rs1 = parse_atom(arch, ops[1]);
            let raw_shamt = parse_atom(arch, ops[2]);
            let shamt_mask = if w == 8 { 63u64 } else { 31u64 };
            let shamt = if raw_shamt.space == Space::Constant {
                VarNode::constant(raw_shamt.offset & shamt_mask, w)
            } else {
                let t = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(t.clone()),
                    inputs: vec![raw_shamt, VarNode::constant(shamt_mask, w)],
                    note: None,
                });
                t
            };
            if mnem.starts_with("bext") {
                let shifted = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::LShr,
                    output: Some(shifted.clone()),
                    inputs: vec![rs1, shamt],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst),
                    inputs: vec![shifted, VarNode::constant(1, w)],
                    note: None,
                });
            } else {
                let bit = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(bit.clone()),
                    inputs: vec![VarNode::constant(1, w), shamt],
                    note: None,
                });
                let (op, mask) = if mnem.starts_with("bset") {
                    (Op::Or, bit)
                } else if mnem.starts_with("binv") {
                    (Op::Xor, bit)
                } else {
                    let inv = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Not,
                        output: Some(inv.clone()),
                        inputs: vec![bit],
                        note: None,
                    });
                    (Op::And, inv)
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst),
                    inputs: vec![rs1, mask],
                    note: None,
                });
            }
            return true;
        }
        "sh1add" | "sh2add" | "sh3add" | "add.uw" | "sh1add.uw" | "sh2add.uw" | "sh3add.uw"
            if ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let mut rs1 = parse_atom(arch, ops[1]);
            let rs2 = parse_atom(arch, ops[2]);
            let lhs = if mnem.ends_with(".uw") && w == 8 {
                rs1.size = 4;
                let z = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(z.clone()),
                    inputs: vec![rs1],
                    note: None,
                });
                z
            } else {
                rs1
            };
            let shift = if mnem.starts_with("sh1") {
                1u64
            } else if mnem.starts_with("sh2") {
                2u64
            } else if mnem.starts_with("sh3") {
                3u64
            } else {
                0u64
            };
            let term = if shift > 0 {
                let s = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(s.clone()),
                    inputs: vec![lhs, VarNode::constant(shift, w)],
                    note: None,
                });
                s
            } else {
                lhs
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(dst),
                inputs: vec![term, rs2],
                note: None,
            });
            return true;
        }
        "slli.uw" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let mut rs1 = parse_atom(arch, ops[1]);
            let shamt = parse_atom(arch, ops[2]);
            rs1.size = 4;
            let z = next_temp(addr, seq, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::ZExt,
                output: Some(z.clone()),
                inputs: vec![rs1],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(dst),
                inputs: vec![z, VarNode::constant(shamt.offset & 0x3F, w)],
                note: None,
            });
            return true;
        }
        "rol" | "ror" | "rori" | "rolw" | "rorw" | "roriw" if ops.len() >= 3 => {
            let is_word = mnem.ends_with('w');
            let bits: u64 = if is_word { 32 } else { u64::from(w) * 8 };
            let rw: u16 = if is_word { 4 } else { w };
            let mask = bits - 1;
            let dst = parse_atom(arch, ops[0]);
            let mut lhs = parse_atom(arch, ops[1]);
            lhs.size = rw;
            let rhs_raw = parse_atom(arch, ops[2]);
            let sh = if rhs_raw.space == Space::Constant {
                VarNode::constant(rhs_raw.offset & mask, rw)
            } else {
                let mut r = rhs_raw;
                r.size = rw;
                let m = next_temp(addr, seq, rw);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(m.clone()),
                    inputs: vec![r, VarNode::constant(mask, rw)],
                    note: None,
                });
                m
            };
            let inv_sh = if sh.space == Space::Constant {
                VarNode::constant((bits - sh.offset) & mask, rw)
            } else {
                let d = next_temp(addr, seq, rw);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Sub,
                    output: Some(d.clone()),
                    inputs: vec![VarNode::constant(bits, rw), sh.clone()],
                    note: None,
                });
                let m = next_temp(addr, seq, rw);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(m.clone()),
                    inputs: vec![d, VarNode::constant(mask, rw)],
                    note: None,
                });
                m
            };
            let is_left = mnem.starts_with("rol");
            let p1 = next_temp(addr, seq, rw);
            let p2 = next_temp(addr, seq, rw);
            out.push(ZirInsn {
                address: addr,
                op: if is_left { Op::Shl } else { Op::LShr },
                output: Some(p1.clone()),
                inputs: vec![lhs.clone(), sh],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: if is_left { Op::LShr } else { Op::Shl },
                output: Some(p2.clone()),
                inputs: vec![lhs, inv_sh],
                note: None,
            });
            if is_word && w == 8 {
                let res = next_temp(addr, seq, 4);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(res.clone()),
                    inputs: vec![p1, p2],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(dst),
                    inputs: vec![res],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst),
                    inputs: vec![p1, p2],
                    note: None,
                });
            }
            return true;
        }
        "addw" | "addiw" | "subw" | "c.addiw" | "c.addw" | "c.subw" | "mulw" | "divw" | "divuw"
        | "remw" | "remuw"
            if ops.len() >= 2 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let (lhs, rhs) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            let op = match mnem {
                "subw" | "c.subw" => Op::Sub,
                "mulw" => Op::Mul,
                "divw" => Op::SDiv,
                "divuw" => Op::UDiv,
                "remw" => Op::SRem,
                "remuw" => Op::URem,
                _ => Op::Add,
            };
            let mut l4 = lhs;
            let mut r4 = rhs;
            l4.size = 4;
            r4.size = 4;
            let tmp = next_temp(addr, seq, 4);
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(tmp.clone()),
                inputs: vec![l4, r4],
                note: None,
            });
            if w == 8 {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(dst),
                    inputs: vec![tmp],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![tmp],
                    note: None,
                });
            }
            return true;
        }
        "mulh" | "mulhu" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = parse_atom(arch, ops[1]);
            let rhs = parse_atom(arch, ops[2]);
            out.push(ZirInsn {
                address: addr,
                op: if mnem == "mulh" { Op::SMulH } else { Op::UMulH },
                output: Some(dst),
                inputs: vec![lhs, rhs],
                note: None,
            });
            return true;
        }
        "mulhsu" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = parse_atom(arch, ops[1]);
            let rhs = parse_atom(arch, ops[2]);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs: vec![lhs, rhs],
                note: Some("pcodeop:rv_mulhsu".into()),
            });
            return true;
        }
        "c.lwsp" | "c.ldsp" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let addr_node = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            let bytes = if mnem == "c.ldsp" { 8 } else { 4 };
            let tmp = next_temp(addr, seq, bytes);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(tmp.clone()),
                inputs: vec![addr_node],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: if bytes < w { Op::SExt } else { Op::Copy },
                output: Some(dst),
                inputs: vec![tmp],
                note: None,
            });
            return true;
        }
        "c.swsp" | "c.sdsp" if ops.len() >= 2 => {
            let mut val = parse_atom(arch, ops[0]);
            val.size = if mnem == "c.sdsp" { 8 } else { 4 };
            let addr_node = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![addr_node, val],
                note: None,
            });
            return true;
        }
        // RVA Atomics (with optional .aq / .rl / .aqrl ordering suffixes)
        m if {
            let base = m
                .trim_end_matches(".aqrl")
                .trim_end_matches(".aq")
                .trim_end_matches(".rl");
            matches!(base, "lr.w" | "lr.d")
        } && ops.len() >= 2 =>
        {
            let base = m
                .trim_end_matches(".aqrl")
                .trim_end_matches(".aq")
                .trim_end_matches(".rl");
            let bytes = if base.ends_with(".w") { 4 } else { 8 };
            let dst = parse_atom(arch, ops[0]);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            let tmp = if dst.size != bytes {
                Some(next_temp(addr, seq, bytes))
            } else {
                None
            };
            let load_dst = tmp.clone().unwrap_or_else(|| dst.clone());
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(crate::ir::AtomicOp::LoadExclusive),
                output: Some(load_dst.clone()),
                inputs: vec![ptr],
                note: Some(mnem.to_owned()),
            });
            if tmp.is_some() {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(dst),
                    inputs: vec![load_dst],
                    note: None,
                });
            }
            return true;
        }
        m if {
            let base = m
                .trim_end_matches(".aqrl")
                .trim_end_matches(".aq")
                .trim_end_matches(".rl");
            matches!(
                base,
                "sc.w"
                    | "sc.d"
                    | "amoswap.w"
                    | "amoswap.d"
                    | "amoadd.w"
                    | "amoadd.d"
                    | "amoxor.w"
                    | "amoxor.d"
                    | "amoand.w"
                    | "amoand.d"
                    | "amoor.w"
                    | "amoor.d"
                    | "amomin.w"
                    | "amomin.d"
                    | "amomax.w"
                    | "amomax.d"
                    | "amominu.w"
                    | "amominu.d"
                    | "amomaxu.w"
                    | "amomaxu.d"
            )
        } && ops.len() >= 3 =>
        {
            use crate::ir::AtomicOp;
            let base = m
                .trim_end_matches(".aqrl")
                .trim_end_matches(".aq")
                .trim_end_matches(".rl");
            let bytes = if base.ends_with(".w") { 4 } else { 8 };
            let atomic_op = match base {
                "sc.w" | "sc.d" => AtomicOp::StoreExclusive,
                "amoswap.w" | "amoswap.d" => AtomicOp::Exchange,
                "amoadd.w" | "amoadd.d" => AtomicOp::FetchAdd,
                "amoxor.w" | "amoxor.d" => AtomicOp::FetchXor,
                "amoand.w" | "amoand.d" => AtomicOp::FetchAnd,
                "amoor.w" | "amoor.d" => AtomicOp::FetchOr,
                "amomin.w" | "amomin.d" => AtomicOp::FetchMin,
                "amomax.w" | "amomax.d" => AtomicOp::FetchMax,
                "amominu.w" | "amominu.d" => AtomicOp::FetchUMin,
                "amomaxu.w" | "amomaxu.d" => AtomicOp::FetchUMax,
                _ => unreachable!(),
            };
            let dst = parse_atom(arch, ops[0]);
            let mut val = parse_atom(arch, ops[1]);
            val.size = bytes;
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[2], frame, out);
            let tmp = if dst.size != bytes && atomic_op != AtomicOp::StoreExclusive {
                Some(next_temp(addr, seq, bytes))
            } else {
                None
            };
            let op_dst = tmp.clone().unwrap_or_else(|| dst.clone());
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(atomic_op),
                output: Some(op_dst.clone()),
                inputs: vec![ptr, val],
                note: Some(mnem.to_owned()),
            });
            if tmp.is_some() {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(dst),
                    inputs: vec![op_dst],
                    note: None,
                });
            }
            return true;
        }
        // RVF / RVD Load / Store
        "flw" | "fld" if ops.len() >= 2 => {
            let bytes = if mnem == "flw" { 4 } else { 8 };
            let dst = parse_fp_atom(arch, ops[0], bytes);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(dst),
                inputs: vec![ptr],
                note: None,
            });
            return true;
        }
        "fsw" | "fsd" if ops.len() >= 2 => {
            let bytes = if mnem == "fsw" { 4 } else { 8 };
            let val = parse_fp_atom(arch, ops[0], bytes);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, val],
                note: None,
            });
            return true;
        }
        // RVF / RVD Arithmetic & FMA
        "fadd.s" | "fsub.s" | "fmul.s" | "fdiv.s" | "fadd.d" | "fsub.d" | "fmul.d" | "fdiv.d"
            if ops.len() >= 3 =>
        {
            let bytes = if mnem.ends_with(".s") { 4 } else { 8 };
            let dst = parse_fp_atom(arch, ops[0], bytes);
            let a = parse_fp_atom(arch, ops[1], bytes);
            let b = parse_fp_atom(arch, ops[2], bytes);
            let op = match &mnem[..4] {
                "fadd" => Op::FAdd,
                "fsub" => Op::FSub,
                "fmul" => Op::FMul,
                _ => Op::FDiv,
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![a, b],
                note: None,
            });
            return true;
        }
        "fmadd.s" | "fmsub.s" | "fnmsub.s" | "fnmadd.s" | "fmadd.d" | "fmsub.d" | "fnmsub.d"
        | "fnmadd.d"
            if ops.len() >= 4 =>
        {
            let bytes = if mnem.ends_with(".s") { 4 } else { 8 };
            let dst = parse_fp_atom(arch, ops[0], bytes);
            let a = parse_fp_atom(arch, ops[1], bytes);
            let b = parse_fp_atom(arch, ops[2], bytes);
            let c = parse_fp_atom(arch, ops[3], bytes);
            let prod = next_temp(addr, seq, bytes);
            out.push(ZirInsn {
                address: addr,
                op: Op::FMul,
                output: Some(prod.clone()),
                inputs: vec![a, b],
                note: None,
            });
            let (op, lhs, rhs, neg_res) = if mnem.starts_with("fmadd") {
                (Op::FAdd, prod, c, false)
            } else if mnem.starts_with("fmsub") {
                (Op::FSub, prod, c, false)
            } else if mnem.starts_with("fnmsub") {
                (Op::FSub, c, prod, false)
            } else {
                (Op::FAdd, prod, c, true)
            };
            if neg_res {
                let sum = next_temp(addr, seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(sum.clone()),
                    inputs: vec![lhs, rhs],
                    note: None,
                });
                let sign_bit = if bytes == 4 {
                    0x8000_0000u64
                } else {
                    0x8000_0000_0000_0000u64
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Xor,
                    output: Some(dst),
                    inputs: vec![sum, VarNode::constant(sign_bit, bytes)],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst),
                    inputs: vec![lhs, rhs],
                    note: None,
                });
            }
            return true;
        }
        "feq.s" | "flt.s" | "fle.s" | "feq.d" | "flt.d" | "fle.d" if ops.len() >= 3 => {
            let bytes = if mnem.ends_with(".s") { 4 } else { 8 };
            let dst = parse_atom(arch, ops[0]);
            let a = parse_fp_atom(arch, ops[1], bytes);
            let b = parse_fp_atom(arch, ops[2], bytes);
            let sym = if mnem.starts_with("feq") {
                "=="
            } else if mnem.starts_with("flt") {
                "<"
            } else {
                "<="
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::FCmp,
                output: Some(dst),
                inputs: vec![a, b],
                note: Some(sym.into()),
            });
            return true;
        }
        "fmv.s" | "fmv.d" | "fmv.x.w" | "fmv.w.x" | "fmv.x.d" | "fmv.d.x" | "fsgnj.s"
        | "fsgnj.d" | "fneg.s" | "fneg.d" | "fabs.s" | "fabs.d"
            if ops.len() >= 2 =>
        {
            let fp_bytes = if mnem.ends_with(".s") || mnem.ends_with(".w") {
                4
            } else {
                8
            };
            let dst = parse_fp_atom(arch, ops[0], fp_bytes);
            let src = parse_fp_atom(arch, ops[1], fp_bytes);
            if mnem.starts_with("fneg") {
                let sign = if fp_bytes == 4 {
                    0x8000_0000u64
                } else {
                    0x8000_0000_0000_0000u64
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Xor,
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(sign, fp_bytes)],
                    note: None,
                });
            } else if mnem.starts_with("fabs") {
                let mask = if fp_bytes == 4 {
                    0x7FFF_FFFFu64
                } else {
                    0x7FFF_FFFF_FFFF_FFFFu64
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(mask, fp_bytes)],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
            }
            return true;
        }
        "fcvt.w.s" | "fcvt.wu.s" | "fcvt.l.s" | "fcvt.lu.s" | "fcvt.w.d" | "fcvt.wu.d"
        | "fcvt.l.d" | "fcvt.lu.d"
            if ops.len() >= 2 =>
        {
            let src_sz = if mnem.ends_with(".s") { 4 } else { 8 };
            let dst_sz = if mnem.contains(".w") { 4 } else { 8 };
            let mut dst = parse_atom(arch, ops[0]);
            dst.size = dst_sz;
            let src = parse_fp_atom(arch, ops[1], src_sz);
            let unsigned = mnem.contains("u.");
            out.push(ZirInsn {
                address: addr,
                op: Op::FloatToInt,
                output: Some(dst),
                inputs: vec![src],
                note: unsigned.then(|| "unsigned".into()),
            });
            return true;
        }
        "fcvt.s.w" | "fcvt.s.wu" | "fcvt.s.l" | "fcvt.s.lu" | "fcvt.d.w" | "fcvt.d.wu"
        | "fcvt.d.l" | "fcvt.d.lu"
            if ops.len() >= 2 =>
        {
            let dst_sz = if mnem.starts_with("fcvt.s") { 4 } else { 8 };
            let src_sz = if mnem.ends_with(".w") || mnem.ends_with(".wu") {
                4
            } else {
                8
            };
            let dst = parse_fp_atom(arch, ops[0], dst_sz);
            let mut src = parse_atom(arch, ops[1]);
            src.size = src_sz;
            let unsigned = mnem.ends_with("u");
            out.push(ZirInsn {
                address: addr,
                op: Op::IntToFloat,
                output: Some(dst),
                inputs: vec![src],
                note: unsigned.then(|| "unsigned".into()),
            });
            return true;
        }
        "fcvt.s.d" | "fcvt.d.s" if ops.len() >= 2 => {
            let (dst_sz, src_sz) = if mnem == "fcvt.s.d" { (4, 8) } else { (8, 4) };
            let dst = parse_fp_atom(arch, ops[0], dst_sz);
            let src = parse_fp_atom(arch, ops[1], src_sz);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs: vec![src],
                note: Some(format!("pcodeop:rv_{}", mnem.replace('.', "_"))),
            });
            return true;
        }
        // Zicsr
        "csrrw" | "csrrs" | "csrrc" | "csrrwi" | "csrrsi" | "csrrci" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let csr = zeus_arch::decode::immediate(ops[1]).unwrap_or(0);
            let src = parse_atom(arch, ops[2]);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs: vec![VarNode::constant(csr, 4), src],
                note: Some(format!("pcodeop:rv_{mnem}")),
            });
            return true;
        }
        // RVV 1.0
        "vsetvli" | "vsetivli" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let avl_tok = ops[1].trim();
            let avl = if mnem == "vsetvli" && matches!(avl_tok, "zero" | "x0") {
                VarNode::constant(u64::MAX, 8)
            } else {
                parse_atom(arch, ops[1])
            };
            let (sew, lmul_x8) = parse_rv_vtype_sew_lmul(&ops[2..]);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs: vec![
                    avl,
                    VarNode::constant(sew, 4),
                    VarNode::constant(lmul_x8, 4),
                ],
                note: Some(format!("pcodeop:rvv_{mnem}")),
            });
            return true;
        }
        "vsetvl" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let avl = parse_atom(arch, ops[1]);
            let vtype = parse_atom(arch, ops[2]);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs: vec![avl, vtype],
                note: Some("pcodeop:rvv_vsetvl".into()),
            });
            return true;
        }
        "vle8.v" | "vle16.v" | "vle32.v" | "vle64.v" | "vlm.v" | "vl1re8.v" | "vl1re16.v"
        | "vl1re32.v" | "vl1re64.v" | "vl2re8.v" | "vl2re16.v" | "vl2re32.v" | "vl2re64.v"
        | "vl4re8.v" | "vl4re16.v" | "vl4re32.v" | "vl4re64.v" | "vl8re8.v" | "vl8re16.v"
        | "vl8re32.v" | "vl8re64.v"
            if ops.len() >= 2 =>
        {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let dst = parse_atom(arch, ops[0]);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            let stem = mnem.trim_end_matches(".v");
            let mut inputs = vec![ptr];
            let note = if masked {
                inputs.push(dst.clone());
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs,
                note: Some(note),
            });
            return true;
        }
        "vse8.v" | "vse16.v" | "vse32.v" | "vse64.v" | "vsm.v" | "vs1r.v" | "vs2r.v" | "vs4r.v"
        | "vs8r.v"
            if ops.len() >= 2 =>
        {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let vs = parse_atom(arch, ops[0]);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            let stem = mnem.trim_end_matches(".v");
            let mut inputs = vec![vs, ptr];
            let note = if masked {
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs,
                note: Some(note),
            });
            return true;
        }
        "vlse8.v" | "vlse16.v" | "vlse32.v" | "vlse64.v" | "vluxei8.v" | "vluxei16.v"
        | "vluxei32.v" | "vluxei64.v" | "vloxei8.v" | "vloxei16.v" | "vloxei32.v"
        | "vloxei64.v"
            if ops.len() >= 3 =>
        {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let dst = parse_atom(arch, ops[0]);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            let arg2 = parse_atom(arch, ops[2]);
            let stem = mnem.trim_end_matches(".v");
            let mut inputs = vec![ptr, arg2];
            let note = if masked {
                inputs.push(dst.clone());
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs,
                note: Some(note),
            });
            return true;
        }
        "vsse8.v" | "vsse16.v" | "vsse32.v" | "vsse64.v" | "vsuxei8.v" | "vsuxei16.v"
        | "vsuxei32.v" | "vsuxei64.v" | "vsoxei8.v" | "vsoxei16.v" | "vsoxei32.v"
        | "vsoxei64.v"
            if ops.len() >= 3 =>
        {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let vs = parse_atom(arch, ops[0]);
            let ptr = parse_rv_paren_addr(arch, addr, seq, ops[1], frame, out);
            let arg2 = parse_atom(arch, ops[2]);
            let stem = mnem.trim_end_matches(".v");
            let mut inputs = vec![vs, ptr, arg2];
            let note = if masked {
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs,
                note: Some(note),
            });
            return true;
        }
        "vmv.v.v" | "vmv.v.x" | "vmv.v.i" | "vmv.x.s" | "vmv.s.x" | "vfmv.v.f" | "vfmv.f.s"
        | "vfmv.s.f" | "vcpop.m" | "vfirst.m" | "viota.m" | "vzext.vf2" | "vsext.vf2"
        | "vzext.vf4" | "vsext.vf4" | "vzext.vf8" | "vsext.vf8"
            if ops.len() >= 2 =>
        {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let mut inputs = vec![src];
            let stem = mnem.replace('.', "_");
            let note = if masked {
                inputs.push(dst.clone());
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs,
                note: Some(note),
            });
            return true;
        }
        "vid.v" if !ops.is_empty() => {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let dst = parse_atom(arch, ops[0]);
            let mut inputs = Vec::new();
            let note = if masked {
                inputs.push(dst.clone());
                inputs.push(VarNode::reg("v0", 64));
                "pcodeop:rvv_vid_v_m".to_string()
            } else {
                "pcodeop:rvv_vid_v".to_string()
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs,
                note: Some(note),
            });
            return true;
        }
        "vmerge.vvm" | "vmerge.vxm" | "vmerge.vim" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let vs2 = parse_atom(arch, ops[1]);
            let src1 = parse_atom(arch, ops[2]);
            let mask = parse_atom(arch, ops[3]);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs: vec![vs2, src1, mask],
                note: Some(format!("pcodeop:rvv_{}", mnem.replace('.', "_"))),
            });
            return true;
        }
        "vmacc.vv" | "vmacc.vx" | "vnmsac.vv" | "vnmsac.vx" | "vmadd.vv" | "vmadd.vx"
        | "vnmsub.vv" | "vnmsub.vx" | "vwmaccu.vv" | "vwmaccu.vx" | "vwmacc.vv" | "vwmacc.vx"
        | "vwmaccsu.vv" | "vfmacc.vv" | "vfmacc.vf" | "vfnmsac.vv" | "vfnmsac.vf" | "vfmadd.vv"
        | "vfmadd.vf" | "vfnmsub.vv" | "vfnmsub.vf"
            if ops.len() >= 3 =>
        {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let dst = parse_atom(arch, ops[0]);
            let s1 = parse_atom(arch, ops[1]);
            let s2 = parse_atom(arch, ops[2]);
            let mut inputs = vec![dst.clone(), s1, s2];
            let stem = mnem.replace('.', "_");
            let note = if masked {
                inputs.push(dst.clone());
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs,
                note: Some(note),
            });
            return true;
        }
        m if (m.starts_with('v') && ops.len() >= 3) => {
            let masked = ops.last().is_some_and(|op| op.trim() == "v0.t");
            let dst = parse_atom(arch, ops[0]);
            let vs2 = parse_atom(arch, ops[1]);
            let src2 = parse_atom(arch, ops[2]);
            let mut inputs = vec![vs2, src2];
            let stem = mnem.replace('.', "_");
            let note = if masked {
                inputs.push(dst.clone());
                inputs.push(VarNode::reg("v0", 64));
                format!("pcodeop:rvv_{stem}_m")
            } else {
                format!("pcodeop:rvv_{stem}")
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(dst),
                inputs,
                note: Some(note),
            });
            return true;
        }
        _ => {}
    }

    false
}
