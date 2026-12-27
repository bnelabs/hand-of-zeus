#![forbid(unsafe_code)]

use super::thumb_reg_name;
use crate::decode::{Flow, Instruction};
use crate::structured::{CondCode, MemOp, OpKind, PrefixFlags, RegOp, StructuredInsn};

fn reg(number: u16, high: u16, double: bool) -> String {
    if double {
        format!("d{}", number | (high << 4))
    } else {
        format!("s{}", (number << 1) | high)
    }
}

fn fp_reg_op(number: u16, high: u16, double: bool) -> RegOp {
    if double {
        let idx = number | (high << 4);
        RegOp::new(format!("d{idx}"), 100 + idx, 64)
    } else {
        let idx = (number << 1) | high;
        RegOp::new(format!("s{idx}"), 150 + idx, 32)
    }
}

fn arm_gpr_op(idx: u16) -> RegOp {
    RegOp::new(thumb_reg_name(idx), idx, 32)
}

pub(super) fn decode(first: u16, second: u16, address: u64) -> Option<Instruction> {
    decode_with_pc_base(
        first,
        second,
        address,
        (address as u32).wrapping_add(4) & !3,
    )
}

pub(super) fn decode_with_pc_base(
    first: u16,
    second: u16,
    address: u64,
    pc_base: u32,
) -> Option<Instruction> {
    if !matches!(first & 0xfc00, 0xec00 | 0xfc00) || second & 0x0e00 != 0x0a00 {
        return None;
    }
    let double = second & 0x0100 != 0;
    let d = (first >> 6) & 1;
    let vd = second >> 12;
    let dest = reg(vd, d, double);
    let dest_op = fp_reg_op(vd, d, double);
    let src = reg(second & 0xf, (second >> 5) & 1, double);
    let src_op = fp_reg_op(second & 0xf, (second >> 5) & 1, double);
    let make =
        |mnemonic: String, operands, data_target, s_ops: Vec<OpKind>, prefixes: PrefixFlags| {
            Instruction {
                address,
                size: 4,
                structured: Some(StructuredInsn {
                    opcode: mnemonic.clone(),
                    prefixes,
                    operands: s_ops,
                }),
                mnemonic,
                operands,
                flow: Flow::Linear,
                target: None,
                data_target,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
            }
        };

    let suffix = if double { "f64" } else { "f32" };
    if first & 0xfc00 == 0xfc00 {
        if first & 0xffbc == 0xfeb8 && second & 0x00d0 == 0x0040 {
            let name = ["vrinta", "vrintn", "vrintp", "vrintm"][usize::from(first & 3)];
            return Some(make(
                format!("{name}.{suffix}"),
                format!("{dest}, {src}"),
                None,
                vec![OpKind::Reg(dest_op), OpKind::Reg(src_op)],
                PrefixFlags::default(),
            ));
        }
        if first & 0xff80 == 0xfe00 && second & 0x0050 == 0 {
            let condition = ["eq", "vs", "ge", "gt"][usize::from((first >> 4) & 3)];
            let cond_code = [CondCode::Eq, CondCode::Vs, CondCode::Ge, CondCode::Gt]
                [usize::from((first >> 4) & 3)];
            let lhs = reg(first & 0xf, (second >> 7) & 1, double);
            let lhs_op = fp_reg_op(first & 0xf, (second >> 7) & 1, double);
            return Some(make(
                format!("vsel{condition}.{suffix}"),
                format!("{dest}, {lhs}, {src}"),
                None,
                vec![
                    OpKind::Reg(dest_op),
                    OpKind::Reg(lhs_op),
                    OpKind::Reg(src_op),
                ],
                PrefixFlags {
                    cond: Some(cond_code),
                    ..PrefixFlags::default()
                },
            ));
        }
        return None;
    }

    // VLDR and VSTR use an unscaled four-byte word count and have no writeback.
    if first & 0xff20 == 0xed00 {
        let rn = first & 0xf;
        let load = first & 0x10 != 0;
        if rn == 15 && !load {
            return None;
        }
        let imm = i32::from(second & 0xff) * 4;
        let displacement = if first & 0x80 != 0 { imm } else { -imm };
        let base = thumb_reg_name(rn);
        let memory = if displacement == 0 {
            format!("[{base}]")
        } else {
            format!("[{base}, #{displacement}]")
        };
        let target = (rn == 15).then(|| u64::from(pc_base.wrapping_add_signed(displacement)));
        let mem = OpKind::Mem(MemOp {
            base: Some(arm_gpr_op(rn)),
            index: None,
            scale: 1,
            index_shift: None,
            disp: i64::from(displacement),
            seg: None,
            bits: if double { 64 } else { 32 },
            writeback_disp: None,
            is_post_index: false,
            is_pc_relative: rn == 15,
        });
        return Some(make(
            if load { "vldr" } else { "vstr" }.into(),
            format!("{dest}, {memory}"),
            target,
            vec![OpKind::Reg(dest_op), mem],
            PrefixFlags::default(),
        ));
    }
    if first & 0xfe00 == 0xec00
        && let Some((name, operands, s_ops, prefixes)) = decode_multiple(first, second, double)
    {
        return Some(make(name, operands, None, s_ops, prefixes));
    }
    if !double && first & 0xffef == 0xeee1 && second & 0x0fff == 0x0a10 {
        let from_fpscr = first & 0x10 != 0;
        let r = if vd == 15 && from_fpscr {
            "apsr_nzcv".into()
        } else {
            thumb_reg_name(vd)
        };
        if vd >= 13 && !(from_fpscr && vd == 15) && vd != 14 {
            return None;
        }
        let r_op = if vd == 15 && from_fpscr {
            OpKind::Special("apsr_nzcv".into())
        } else {
            OpKind::Reg(arm_gpr_op(vd))
        };
        let fpscr = OpKind::Special("fpscr".into());
        return Some(if from_fpscr {
            make(
                "vmrs".into(),
                format!("{r}, fpscr"),
                None,
                vec![r_op, fpscr],
                PrefixFlags::default(),
            )
        } else {
            make(
                "vmsr".into(),
                format!("fpscr, {r}"),
                None,
                vec![fpscr, r_op],
                PrefixFlags::default(),
            )
        });
    }
    if !double && first & 0xffe0 == 0xee00 && second & 0x0f7f == 0x0a10 && vd < 15 {
        let s = reg(first & 0xf, (second >> 7) & 1, false);
        let s_op = fp_reg_op(first & 0xf, (second >> 7) & 1, false);
        let r = thumb_reg_name(vd);
        let r_op = arm_gpr_op(vd);
        let (operands, s_ops) = if first & 0x10 != 0 {
            (
                format!("{r}, {s}"),
                vec![OpKind::Reg(r_op), OpKind::Reg(s_op)],
            )
        } else {
            (
                format!("{s}, {r}"),
                vec![OpKind::Reg(s_op), OpKind::Reg(r_op)],
            )
        };
        return Some(make(
            "vmov".into(),
            operands,
            None,
            s_ops,
            PrefixFlags::default(),
        ));
    }
    if second & 0x10 != 0 {
        return None;
    }
    let opcode = first & 0xffb0;
    if opcode == 0xeeb0 {
        if let Some((name, operands, s_ops)) = decode_conversion(first, second, double) {
            return Some(make(name, operands, None, s_ops, PrefixFlags::default()));
        }
        let (name, argument, arg_op) = decode_unary(first, second, src, src_op)?;
        return Some(make(
            format!("{name}.{suffix}"),
            format!("{dest}, {argument}"),
            None,
            vec![OpKind::Reg(dest_op), arg_op],
            PrefixFlags::default(),
        ));
    }
    let alternate = second & 0x40 != 0;
    let name = match (opcode, alternate) {
        (0xee00, false) => "vmla",
        (0xee00, true) => "vmls",
        (0xee10, false) => "vnmls",
        (0xee10, true) => "vnmla",
        (0xee20, false) => "vmul",
        (0xee20, true) => "vnmul",
        (0xee30, false) => "vadd",
        (0xee30, true) => "vsub",
        (0xee80, false) => "vdiv",
        (0xee90, false) => "vfnms",
        (0xee90, true) => "vfnma",
        (0xeea0, false) => "vfma",
        (0xeea0, true) => "vfms",
        _ => return None,
    };
    let lhs = reg(first & 0xf, (second >> 7) & 1, double);
    let lhs_op = fp_reg_op(first & 0xf, (second >> 7) & 1, double);
    Some(make(
        format!("{name}.{suffix}"),
        format!("{dest}, {lhs}, {src}"),
        None,
        vec![
            OpKind::Reg(dest_op),
            OpKind::Reg(lhs_op),
            OpKind::Reg(src_op),
        ],
        PrefixFlags::default(),
    ))
}

fn decode_conversion(
    first: u16,
    second: u16,
    double: bool,
) -> Option<(String, String, Vec<OpKind>)> {
    if second & 0x40 == 0 {
        return None;
    }
    let op = first & 0xf;
    let flag = second & 0x80 != 0;
    let dest_reg = |d| reg(second >> 12, (first >> 6) & 1, d);
    let dest_op = |d| fp_reg_op(second >> 12, (first >> 6) & 1, d);
    let source_reg = |d| reg(second & 0xf, (second >> 5) & 1, d);
    let source_op = |d| fp_reg_op(second & 0xf, (second >> 5) & 1, d);
    let float = if double { "f64" } else { "f32" };
    let (dst_ty, src_ty, operands, s_ops) = match op {
        7 if flag => {
            let other = if double { "f32" } else { "f64" };
            (
                other,
                float,
                format!("{}, {}", dest_reg(!double), source_reg(double)),
                vec![
                    OpKind::Reg(dest_op(!double)),
                    OpKind::Reg(source_op(double)),
                ],
            )
        }
        8 => {
            let integer = if flag { "s32" } else { "u32" };
            (
                float,
                integer,
                format!("{}, {}", dest_reg(double), source_reg(false)),
                vec![OpKind::Reg(dest_op(double)), OpKind::Reg(source_op(false))],
            )
        }
        0xc | 0xd => {
            let integer = if op == 0xd { "s32" } else { "u32" };
            let mnemonic = if flag { "vcvt" } else { "vcvtr" };
            return Some((
                format!("{mnemonic}.{integer}.{float}"),
                format!("{}, {}", dest_reg(false), source_reg(double)),
                vec![OpKind::Reg(dest_op(false)), OpKind::Reg(source_op(double))],
            ));
        }
        0xa | 0xb | 0xe | 0xf => {
            let width: u16 = if flag { 32 } else { 16 };
            let immediate = ((second & 0xf) << 1) | ((second >> 5) & 1);
            let frac = width.checked_sub(immediate).filter(|&n| n != 0)?;
            let integer = match (op & 1 != 0, flag) {
                (false, false) => "s16",
                (false, true) => "s32",
                (true, false) => "u16",
                (true, true) => "u32",
            };
            let (dst, src) = if op >= 0xe {
                (integer, float)
            } else {
                (float, integer)
            };
            let fp = dest_reg(double);
            let fp_o = dest_op(double);
            (
                dst,
                src,
                format!("{fp}, {fp}, #{frac}"),
                vec![
                    OpKind::Reg(fp_o.clone()),
                    OpKind::Reg(fp_o),
                    OpKind::Imm {
                        value: i64::from(frac),
                        bits: 8,
                        signed: false,
                    },
                ],
            )
        }
        _ => return None,
    };
    Some((format!("vcvt.{dst_ty}.{src_ty}"), operands, s_ops))
}

fn decode_unary(
    first: u16,
    second: u16,
    src: String,
    src_op: RegOp,
) -> Option<(&'static str, String, OpKind)> {
    if second & 0xf0 == 0 {
        let immediate = ((first & 0xf) << 4) | (second & 0xf);
        let exponent_base = if immediate & 0x40 != 0 { -3 } else { 1 };
        let exponent = exponent_base + i32::from((immediate >> 4) & 3);
        let sign = if immediate & 0x80 != 0 { -1.0 } else { 1.0 };
        let value = sign * (1.0 + f64::from(immediate & 0xf) / 16.0) * 2.0_f64.powi(exponent);
        return Some((
            "vmov",
            format!("#{value}"),
            OpKind::Special(format!("#{value}")),
        ));
    }
    if second & 0x40 == 0 {
        return None;
    }
    let high = second & 0x80 != 0;
    let name = match (first & 0xf, high) {
        (0, false) => "vmov",
        (0, true) => "vabs",
        (1, false) => "vneg",
        (1, true) => "vsqrt",
        (4 | 5, false) => "vcmp",
        (4 | 5, true) => "vcmpe",
        _ => return None,
    };
    if first & 0xf == 5 {
        if second & 0x2f != 0 {
            return None;
        }
        Some((name, "#0.0".into(), OpKind::Special("#0.0".into())))
    } else {
        Some((name, src, OpKind::Reg(src_op)))
    }
}

fn decode_multiple(
    first: u16,
    second: u16,
    double: bool,
) -> Option<(String, String, Vec<OpKind>, PrefixFlags)> {
    let pre = first & 0x100 != 0;
    let up = first & 0x80 != 0;
    let writeback = first & 0x20 != 0;
    let load = first & 0x10 != 0;
    let rn = first & 0xf;
    if rn == 15 || !matches!((pre, up, writeback), (false, true, _) | (true, false, true)) {
        return None;
    }
    let words = second & 0xff;
    let high = (first >> 6) & 1;
    let vd = second >> 12;
    let (start, count, prefix) = if double {
        if !words.is_multiple_of(2) {
            return None;
        }
        (vd | (high << 4), words / 2, 'd')
    } else {
        ((vd << 1) | high, words, 's')
    };
    if count == 0 || start + count > 32 || (double && count > 16) {
        return None;
    }
    let reg_ops: Vec<RegOp> = (start..start + count)
        .map(|index| {
            if double {
                RegOp::new(format!("d{index}"), 100 + index, 64)
            } else {
                RegOp::new(format!("s{index}"), 150 + index, 32)
            }
        })
        .collect();
    let registers = (start..start + count)
        .map(|index| format!("{prefix}{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    if rn == 13 && writeback && (!up && !load || up && load) {
        return Some((
            if load { "vpop" } else { "vpush" }.into(),
            format!("{{{registers}}}"),
            vec![OpKind::RegList(reg_ops)],
            PrefixFlags {
                writeback: true,
                ..PrefixFlags::default()
            },
        ));
    }
    let name = format!(
        "v{}m{}",
        if load { "ld" } else { "st" },
        if up { "ia" } else { "db" }
    );
    let wb_suffix = if writeback { "!" } else { "" };
    Some((
        name,
        format!("{}{wb_suffix}, {{{registers}}}", thumb_reg_name(rn)),
        vec![OpKind::Reg(arm_gpr_op(rn)), OpKind::RegList(reg_ops)],
        PrefixFlags {
            writeback,
            ..PrefixFlags::default()
        },
    ))
}
