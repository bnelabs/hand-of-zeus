#![forbid(unsafe_code)]

use super::thumb_reg_name;
use crate::decode::{Flow, Instruction};

fn reg(number: u16, high: u16, double: bool) -> String {
    if double {
        format!("d{}", number | (high << 4))
    } else {
        format!("s{}", (number << 1) | high)
    }
}

pub(super) fn decode(first: u16, second: u16, address: u64) -> Option<Instruction> {
    if first & 0xfc00 != 0xec00 || second & 0x0e00 != 0x0a00 {
        return None;
    }
    let double = second & 0x0100 != 0;
    let d = (first >> 6) & 1;
    let vd = second >> 12;
    let dest = reg(vd, d, double);
    let src = reg(second & 0xf, (second >> 5) & 1, double);
    let make = |mnemonic: String, operands, data_target| Instruction {
        address,
        size: 4,
        mnemonic,
        operands,
        flow: Flow::Linear,
        target: None,
        data_target,
        delay_slots: 0,
        sleigh: None,
    };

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
        let target = (rn == 15).then(|| {
            let pc = (address as u32).wrapping_add(4) & !3;
            u64::from(pc.wrapping_add_signed(displacement))
        });
        return Some(make(
            if load { "vldr" } else { "vstr" }.into(),
            format!("{dest}, {memory}"),
            target,
        ));
    }
    if first & 0xfe00 == 0xec00
        && let Some((name, operands)) = decode_multiple(first, second, double)
    {
        return Some(make(name, operands, None));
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
        return Some(if from_fpscr {
            make("vmrs".into(), format!("{r}, fpscr"), None)
        } else {
            make("vmsr".into(), format!("fpscr, {r}"), None)
        });
    }
    if !double && first & 0xffe0 == 0xee00 && second & 0x0f7f == 0x0a10 && vd < 15 {
        let s = reg(first & 0xf, (second >> 7) & 1, false);
        let r = thumb_reg_name(vd);
        let operands = if first & 0x10 != 0 {
            format!("{r}, {s}")
        } else {
            format!("{s}, {r}")
        };
        return Some(make("vmov".into(), operands, None));
    }
    if second & 0x10 != 0 {
        return None;
    }
    let suffix = if double { "f64" } else { "f32" };
    let opcode = first & 0xffb0;
    if opcode == 0xeeb0 {
        let (name, argument) = decode_unary(first, second, src)?;
        return Some(make(
            format!("{name}.{suffix}"),
            format!("{dest}, {argument}"),
            None,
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
    Some(make(
        format!("{name}.{suffix}"),
        format!("{dest}, {lhs}, {src}"),
        None,
    ))
}

fn decode_unary(first: u16, second: u16, src: String) -> Option<(&'static str, String)> {
    if second & 0xf0 == 0 {
        let immediate = ((first & 0xf) << 4) | (second & 0xf);
        let exponent_base = if immediate & 0x40 != 0 { -3 } else { 1 };
        let exponent = exponent_base + i32::from((immediate >> 4) & 3);
        let sign = if immediate & 0x80 != 0 { -1.0 } else { 1.0 };
        let value = sign * (1.0 + f64::from(immediate & 0xf) / 16.0) * 2.0_f64.powi(exponent);
        return Some(("vmov", format!("#{value}")));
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
    let arg = if first & 0xf == 5 {
        if second & 0x2f != 0 {
            return None;
        }
        "#0.0".into()
    } else {
        src
    };
    Some((name, arg))
}

fn decode_multiple(first: u16, second: u16, double: bool) -> Option<(String, String)> {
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
    let registers = (start..start + count)
        .map(|index| format!("{prefix}{index}"))
        .collect::<Vec<_>>()
        .join(", ");
    if rn == 13 && writeback && (!up && !load || up && load) {
        return Some((
            if load { "vpop" } else { "vpush" }.into(),
            format!("{{{registers}}}"),
        ));
    }
    let name = format!(
        "v{}m{}",
        if load { "ld" } else { "st" },
        if up { "ia" } else { "db" }
    );
    let writeback = if writeback { "!" } else { "" };
    Some((
        name,
        format!("{}{writeback}, {{{registers}}}", thumb_reg_name(rn)),
    ))
}
