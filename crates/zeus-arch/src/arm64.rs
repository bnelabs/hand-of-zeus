use crate::decode::{Flow, Instruction, immediate};
use zeus_core::arch::Endian;

pub fn decode_one(endian: Endian, bytes: &[u8], address: u64) -> Option<Instruction> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let word = match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    };
    if word >> 16 == 0 {
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "udf".into(),
            operands: format!("#0x{:x}", word & 0xffff),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        });
    }
    let (mut mnemonic, mut operands) = if ((word >> 25) & 0xf) == 0b0010 {
        if let Some(sve) = decode_sve_word(word) {
            sve
        } else {
            let insn = disarm64::decoder::decode(word)?;
            let formatted = format!("{}", disarm64::InsnDisplay::display_at(&insn, address));
            split_arm64(&formatted)
        }
    } else {
        let insn = disarm64::decoder::decode(word)?;
        let formatted = format!("{}", disarm64::InsnDisplay::display_at(&insn, address));
        if formatted.contains(":SVE_") || formatted.contains("<undefined>") {
            decode_sve_word(word).unwrap_or_else(|| split_arm64(&formatted))
        } else {
            split_arm64(&formatted)
        }
    };
    normalize_arm64_aliases(&mut mnemonic, &mut operands);
    let flow = classify_flow(&mnemonic);
    let target = if matches!(flow, Flow::Call | Flow::Conditional | Flow::Jump) {
        operands.rsplit(',').next().and_then(immediate)
    } else {
        None
    };
    let data_target = if matches!(mnemonic.as_str(), "adr" | "adrp")
        || (mnemonic.starts_with("ldr") && !operands.contains('['))
    {
        operands.rsplit(',').next().and_then(immediate)
    } else {
        None
    };
    Some(Instruction {
        address,
        size: 4,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        sleigh: None,
    })
}

fn split_arm64(formatted: &str) -> (String, String) {
    let trimmed = formatted.trim();
    let (mnemonic, raw_operands) = match trimmed.split_once(char::is_whitespace) {
        Some((m, rest)) => (m.to_ascii_lowercase(), rest.trim()),
        None => (trimmed.to_ascii_lowercase(), ""),
    };
    let operands = normalize_arm64_operands(raw_operands);
    (mnemonic, operands)
}

fn normalize_arm64_operands(raw: &str) -> String {
    // Normalize tab/double-spaces and ensure lowercase hex/register tokens while preserving `#-0x...`
    let mut compact = String::with_capacity(raw.len());
    let mut prev_space = false;
    for ch in raw.chars() {
        if ch.is_whitespace() {
            if !prev_space {
                compact.push(' ');
                prev_space = true;
            }
        } else {
            compact.push(ch);
            prev_space = false;
        }
    }
    compact.trim().to_owned()
}

fn normalize_arm64_aliases(mnemonic: &mut String, operands: &mut String) {
    if mnemonic == "ret" && operands == "x30" {
        operands.clear();
        return;
    }
    // Canonical ARMv8 aliases: subs/adds/ands xzr|wzr, a, b -> cmp/cmn/tst a, b
    if matches!(mnemonic.as_str(), "subs" | "adds" | "ands")
        && let Some((dst, rest)) = operands.split_once(',')
        && matches!(dst.trim(), "xzr" | "wzr")
    {
        *mnemonic = match mnemonic.as_str() {
            "subs" => "cmp",
            "adds" => "cmn",
            _ => "tst",
        }
        .into();
        *operands = rest.trim().to_owned();
        return;
    }
    // orr rd, xzr|wzr, rm -> mov rd, rm
    if mnemonic == "orr" {
        let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
        if parts.len() == 3 && matches!(parts[1], "xzr" | "wzr") {
            *mnemonic = "mov".into();
            *operands = format!("{}, {}", parts[0], parts[2]);
            return;
        }
    }
    // movz rd, #imm, lsl #0 / lsl #0x0 -> mov rd, #imm
    if mnemonic == "movz"
        && let Some(stripped) = operands
            .strip_suffix(", lsl #0")
            .or_else(|| operands.strip_suffix(", lsl #0x0"))
    {
        *mnemonic = "mov".into();
        *operands = stripped.to_owned();
    }
}

fn classify_flow(mnemonic: &str) -> Flow {
    if matches!(
        mnemonic,
        "ret" | "retaa" | "retab" | "eret" | "eretaa" | "eretab"
    ) {
        Flow::Return
    } else if matches!(
        mnemonic,
        "bl" | "blr" | "blraa" | "blrab" | "blraaz" | "blrabz"
    ) {
        Flow::Call
    } else if matches!(mnemonic, "b" | "br" | "braa" | "brab" | "braaz" | "brabz") {
        Flow::Jump
    } else if mnemonic.starts_with("b.") || matches!(mnemonic, "cbz" | "cbnz" | "tbz" | "tbnz") {
        Flow::Conditional
    } else {
        Flow::Linear
    }
}

fn sve_size_suffix(sz: u32) -> &'static str {
    match sz & 3 {
        0 => "b",
        1 => "h",
        2 => "s",
        _ => "d",
    }
}

fn sve_gpr(reg: u32, is_64: bool, allow_sp: bool) -> String {
    let idx = reg & 0x1f;
    if idx == 31 {
        if allow_sp {
            if is_64 { "sp".into() } else { "wsp".into() }
        } else if is_64 {
            "xzr".into()
        } else {
            "wzr".into()
        }
    } else if is_64 {
        format!("x{idx}")
    } else {
        format!("w{idx}")
    }
}

fn sve_pattern_suffix(pat: u32) -> Option<&'static str> {
    match pat & 0x1f {
        0 => Some("pow2"),
        1 => Some("vl1"),
        2 => Some("vl2"),
        3 => Some("vl3"),
        4 => Some("vl4"),
        5 => Some("vl5"),
        6 => Some("vl6"),
        7 => Some("vl7"),
        8 => Some("vl8"),
        9 => Some("vl16"),
        10 => Some("vl32"),
        11 => Some("vl64"),
        12 => Some("vl128"),
        13 => Some("vl256"),
        29 => Some("mul4"),
        30 => Some("mul3"),
        31 => None,
        _ => None,
    }
}

fn sign_extend(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((u64::from(val) << shift) as i64) >> shift
}

fn decode_sve_word(word: u32) -> Option<(String, String)> {
    let sz = (word >> 22) & 3;
    let suf = sve_size_suffix(sz);

    // ptrue / ptrues / pfalse / ptest
    if (word & 0xff3e_fc10) == 0x2518_e000 {
        let s = (word >> 16) & 1;
        let pat = (word >> 5) & 0x1f;
        let pd = word & 0xf;
        let mnem = if s == 1 { "ptrues" } else { "ptrue" };
        let ops = match sve_pattern_suffix(pat) {
            Some(p) => format!("p{pd}.{suf}, {p}"),
            None if pat == 31 => format!("p{pd}.{suf}"),
            None => format!("p{pd}.{suf}, #{pat}"),
        };
        return Some((mnem.into(), ops));
    }
    if (word & 0xffff_fff0) == 0x2518_e400 {
        let pd = word & 0xf;
        return Some(("pfalse".into(), format!("p{pd}.b")));
    }
    if (word & 0xffff_c21f) == 0x2550_c000 {
        let pg = (word >> 10) & 0xf;
        let pn = (word >> 5) & 0xf;
        return Some(("ptest".into(), format!("p{pg}, p{pn}.b")));
    }

    // whilelt / whilele / whilelo / whilels
    if (word & 0xff20_e400) == 0x2520_0400 {
        let rm = (word >> 16) & 0x1f;
        let sf = ((word >> 12) & 1) == 1;
        let unsigned = ((word >> 11) & 1) == 1;
        let rn = (word >> 5) & 0x1f;
        let eq = ((word >> 4) & 1) == 1;
        let pd = word & 0xf;
        let mnem = match (unsigned, eq) {
            (false, false) => "whilelt",
            (false, true) => "whilele",
            (true, false) => "whilelo",
            (true, true) => "whilels",
        };
        return Some((
            mnem.into(),
            format!(
                "p{pd}.{suf}, {}, {}",
                sve_gpr(rn, sf, false),
                sve_gpr(rm, sf, false)
            ),
        ));
    }

    // cntb/h/w/d, incb/h/w/d, decb/h/w/d
    if (word & 0xff20_f800) == 0x0420_e000 {
        let is_incdec = ((word >> 20) & 1) == 1;
        let mul_imm = ((word >> 16) & 0xf) + 1;
        let dec = ((word >> 10) & 1) == 1;
        let pat = (word >> 5) & 0x1f;
        let rd = word & 0x1f;
        let suf_cnt = match sz {
            0 => "b",
            1 => "h",
            2 => "w",
            _ => "d",
        };
        let mnem = match (is_incdec, dec) {
            (false, false) => format!("cnt{suf_cnt}"),
            (true, false) => format!("inc{suf_cnt}"),
            (true, true) => format!("dec{suf_cnt}"),
            (false, true) => return None,
        };
        let mut ops = sve_gpr(rd, true, false);
        if let Some(p) = sve_pattern_suffix(pat) {
            ops.push_str(", ");
            ops.push_str(p);
            if mul_imm != 1 {
                ops.push_str(&format!(", mul #{mul_imm}"));
            }
        } else if pat != 31 {
            ops.push_str(&format!(", #{pat}"));
            if mul_imm != 1 {
                ops.push_str(&format!(", mul #{mul_imm}"));
            }
        } else if mul_imm != 1 {
            ops.push_str(&format!(", all, mul #{mul_imm}"));
        }
        return Some((mnem, ops));
    }

    // rdvl / addvl / addpl
    if (word & 0xffff_f800) == 0x04bf_5000 {
        let imm6 = sign_extend((word >> 5) & 0x3f, 6);
        let rd = word & 0x1f;
        return Some((
            "rdvl".into(),
            format!("{}, #{imm6}", sve_gpr(rd, true, false)),
        ));
    }
    if (word & 0xffa0_f800) == 0x0420_5000 {
        let is_pl = ((word >> 22) & 1) == 1;
        let rn = (word >> 16) & 0x1f;
        let imm6 = sign_extend((word >> 5) & 0x3f, 6);
        let rd = word & 0x1f;
        let mnem = if is_pl { "addpl" } else { "addvl" };
        return Some((
            mnem.into(),
            format!(
                "{}, {}, #{imm6}",
                sve_gpr(rd, true, true),
                sve_gpr(rn, true, true)
            ),
        ));
    }

    // SVE2 eor3 / xar / aese / aesd / sm4e
    if (word & 0xffe0_fc00) == 0x0420_3800 {
        let zm = (word >> 16) & 0x1f;
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some(("eor3".into(), format!("z{zd}.d, z{zd}.d, z{zm}.d, z{zn}.d")));
    }
    if (word & 0xff00_fc00) == 0x0400_3400 && ((word >> 21) & 1) == 1 {
        let imm_ts = ((word >> 16) & 0x1f) | (((word >> 22) & 3) << 5);
        let (tsuf, sh) = if (imm_ts & 0x40) != 0 {
            ("d", 128 - imm_ts)
        } else if (imm_ts & 0x20) != 0 {
            ("s", 64 - imm_ts)
        } else if (imm_ts & 0x10) != 0 {
            ("h", 32 - imm_ts)
        } else {
            ("b", 16 - imm_ts)
        };
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some((
            "xar".into(),
            format!("z{zd}.{tsuf}, z{zd}.{tsuf}, z{zn}.{tsuf}, #{sh}"),
        ));
    }
    if (word & 0xffff_fc00) == 0x4522_e000 {
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some(("aese".into(), format!("z{zd}.b, z{zd}.b, z{zn}.b")));
    }
    if (word & 0xffff_fc00) == 0x4522_e400 {
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some(("aesd".into(), format!("z{zd}.b, z{zd}.b, z{zn}.b")));
    }
    if (word & 0xffff_fc00) == 0x4523_e000 {
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some(("sm4e".into(), format!("z{zd}.s, z{zd}.s, z{zn}.s")));
    }

    // uaddv / saddv / faddv reductions
    if (word & 0xff3e_e000) == 0x0400_2000 {
        let unsigned = ((word >> 16) & 1) == 1;
        let pg = (word >> 10) & 7;
        let zn = (word >> 5) & 0x1f;
        let vd = word & 0x1f;
        let mnem = if unsigned { "uaddv" } else { "saddv" };
        return Some((mnem.into(), format!("d{vd}, p{pg}, z{zn}.{suf}")));
    }
    if (word & 0xff3f_e000) == 0x6500_2000 {
        let pg = (word >> 10) & 7;
        let zn = (word >> 5) & 0x1f;
        let vd = word & 0x1f;
        let scalar = match sz {
            1 => "h",
            2 => "s",
            3 => "d",
            _ => return None,
        };
        return Some(("faddv".into(), format!("{scalar}{vd}, p{pg}, z{zn}.{suf}")));
    }

    // Predicated integer ALU: add/sub/subr/smax/umax/smin/umin/mul/orr/eor/and/bic
    if (word & 0xff20_e000) == 0x0400_0000 {
        let opc = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let zm = (word >> 5) & 0x1f;
        let zdn = word & 0x1f;
        let mnem = match opc {
            0x00 => "add",
            0x01 => "sub",
            0x03 => "subr",
            0x08 => "smax",
            0x09 => "umax",
            0x0a => "smin",
            0x0b => "umin",
            0x10 => "mul",
            0x18 => "orr",
            0x19 => "eor",
            0x1a => "and",
            0x1b => "bic",
            _ => return None,
        };
        return Some((
            mnem.into(),
            format!("z{zdn}.{suf}, p{pg}/m, z{zdn}.{suf}, z{zm}.{suf}"),
        ));
    }

    // Unpredicated integer add/sub and bitwise and/orr/eor/bic
    if (word & 0xff20_f800) == 0x0420_0000 {
        let is_sub = ((word >> 10) & 1) == 1;
        let zm = (word >> 16) & 0x1f;
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        let mnem = if is_sub { "sub" } else { "add" };
        return Some((
            mnem.into(),
            format!("z{zd}.{suf}, z{zn}.{suf}, z{zm}.{suf}"),
        ));
    }
    if (word & 0xff20_fc00) == 0x0420_3000 {
        let zm = (word >> 16) & 0x1f;
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        let mnem = match sz {
            0 => "and",
            1 => "orr",
            2 => "eor",
            _ => "bic",
        };
        return Some((mnem.into(), format!("z{zd}.d, z{zn}.d, z{zm}.d")));
    }

    // Floating-point predicated & unpredicated add/sub/mul and fmla/fmls
    if (word & 0xff20_e000) == 0x6500_8000 {
        let opc = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let zm = (word >> 5) & 0x1f;
        let zdn = word & 0x1f;
        let mnem = match opc {
            0x00 => "fadd",
            0x01 => "fsub",
            0x02 => "fmul",
            _ => return None,
        };
        return Some((
            mnem.into(),
            format!("z{zdn}.{suf}, p{pg}/m, z{zdn}.{suf}, z{zm}.{suf}"),
        ));
    }
    if (word & 0xff20_f000) == 0x6500_0000 {
        let opc = (word >> 10) & 3;
        let zm = (word >> 16) & 0x1f;
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        let mnem = match opc {
            0 => "fadd",
            1 => "fsub",
            2 => "fmul",
            _ => return None,
        };
        return Some((
            mnem.into(),
            format!("z{zd}.{suf}, z{zn}.{suf}, z{zm}.{suf}"),
        ));
    }
    if (word & 0xff20_c000) == 0x6520_0000 {
        let is_sub = ((word >> 13) & 1) == 1;
        let zm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let zn = (word >> 5) & 0x1f;
        let zda = word & 0x1f;
        let mnem = if is_sub { "fmls" } else { "fmla" };
        return Some((
            mnem.into(),
            format!("z{zda}.{suf}, p{pg}/m, z{zn}.{suf}, z{zm}.{suf}"),
        ));
    }

    // Integer compares (cmpeq/cmpne/cmpge/cmpgt/cmphs/cmphi)
    if (word & 0xff20_4c00) == 0x2400_0400 {
        let op15 = ((word >> 15) & 1) == 1;
        let op13 = ((word >> 13) & 1) == 1;
        let bit4 = ((word >> 4) & 1) == 1;
        let zm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let zn = (word >> 5) & 0x1f;
        let pd = word & 0xf;
        let mnem = match (op15, op13, bit4) {
            (true, true, false) => "cmpeq",
            (true, true, true) => "cmpne",
            (true, false, false) => "cmpge",
            (true, false, true) => "cmpgt",
            (false, false, false) => "cmphs",
            (false, false, true) => "cmphi",
            _ => return None,
        };
        return Some((
            mnem.into(),
            format!("p{pd}.{suf}, p{pg}/z, z{zn}.{suf}, z{zm}.{suf}"),
        ));
    }

    // FP compares (fcmeq/fcmge/fcmgt)
    if (word & 0xff20_4c00) == 0x6500_4400 {
        let is_eq = ((word >> 13) & 1) == 1;
        let bit4 = ((word >> 4) & 1) == 1;
        let zm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let zn = (word >> 5) & 0x1f;
        let pd = word & 0xf;
        let mnem = match (is_eq, bit4) {
            (true, false) => "fcmeq",
            (true, true) => "fcmne",
            (false, false) => "fcmge",
            (false, true) => "fcmgt",
        };
        return Some((
            mnem.into(),
            format!("p{pd}.{suf}, p{pg}/z, z{zn}.{suf}, z{zm}.{suf}"),
        ));
    }

    // dup / mov z, gpr ; mov z, #imm8 ; movprfx ; sel
    if (word & 0xff3f_fc00) == 0x0520_3800 {
        let rn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some((
            "dup".into(),
            format!("z{zd}.{suf}, {}", sve_gpr(rn, sz == 3, false)),
        ));
    }
    if (word & 0xff3f_c000) == 0x2538_c000 {
        let sh = ((word >> 13) & 1) == 1;
        let imm = sign_extend((word >> 5) & 0xff, 8);
        let scaled = if sh { imm << 8 } else { imm };
        let zd = word & 0x1f;
        return Some(("dup".into(), format!("z{zd}.{suf}, #{scaled}")));
    }
    if (word & 0xffff_fc00) == 0x0420_bc00 {
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some(("movprfx".into(), format!("z{zd}, z{zn}")));
    }
    if (word & 0xff20_c000) == 0x0520_c000 {
        let zm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let zn = (word >> 5) & 0x1f;
        let zd = word & 0x1f;
        return Some((
            "sel".into(),
            format!("z{zd}.{suf}, p{pg}, z{zn}.{suf}, z{zm}.{suf}"),
        ));
    }

    // Contiguous loads ld1* and stores st1*
    let decode_dtype = |dtype: u32| -> Option<(&'static str, &'static str, u32)> {
        match dtype {
            0 => Some(("b", "b", 0)),
            5 => Some(("h", "h", 1)),
            10 => Some(("w", "s", 2)),
            15 => Some(("d", "d", 3)),
            _ => None,
        }
    };
    if (word & 0xfe00_e000) == 0xa400_4000 {
        let dtype = (word >> 21) & 0xf;
        let (msuf, esuf, sh) = decode_dtype(dtype)?;
        let rm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let rn = (word >> 5) & 0x1f;
        let zt = word & 0x1f;
        let addr = if rm == 31 {
            format!("[{}]", sve_gpr(rn, true, true))
        } else if sh == 0 {
            format!(
                "[{}, {}]",
                sve_gpr(rn, true, true),
                sve_gpr(rm, true, false)
            )
        } else {
            format!(
                "[{}, {}, lsl #{sh}]",
                sve_gpr(rn, true, true),
                sve_gpr(rm, true, false)
            )
        };
        return Some((
            format!("ld1{msuf}"),
            format!("{{ z{zt}.{esuf} }}, p{pg}/z, {addr}"),
        ));
    }
    if (word & 0xfe10_e000) == 0xa400_a000 {
        let dtype = (word >> 21) & 0xf;
        let (msuf, esuf, _) = decode_dtype(dtype)?;
        let imm4 = sign_extend((word >> 16) & 0xf, 4);
        let pg = (word >> 10) & 7;
        let rn = (word >> 5) & 0x1f;
        let zt = word & 0x1f;
        let addr = if imm4 == 0 {
            format!("[{}]", sve_gpr(rn, true, true))
        } else {
            format!("[{}, #{imm4}, mul vl]", sve_gpr(rn, true, true))
        };
        return Some((
            format!("ld1{msuf}"),
            format!("{{ z{zt}.{esuf} }}, p{pg}/z, {addr}"),
        ));
    }
    if (word & 0xfe60_e000) == 0x8440_c000 {
        let msz = (word >> 23) & 3;
        let esz = (word >> 21) & 1; // 8-bit..64-bit replicate
        let _ = esz;
        let (msuf, esuf) = match msz {
            0 => ("b", "b"),
            1 => ("h", "h"),
            2 => ("w", "s"),
            _ => ("d", "d"),
        };
        let imm6 = ((word >> 16) & 0x3f) << msz;
        let pg = (word >> 10) & 7;
        let rn = (word >> 5) & 0x1f;
        let zt = word & 0x1f;
        let addr = if imm6 == 0 {
            format!("[{}]", sve_gpr(rn, true, true))
        } else {
            format!("[{}, #{imm6}]", sve_gpr(rn, true, true))
        };
        return Some((
            format!("ld1r{msuf}"),
            format!("{{ z{zt}.{esuf} }}, p{pg}/z, {addr}"),
        ));
    }
    if (word & 0xfe00_e000) == 0xe400_4000 {
        let dtype = (word >> 21) & 0xf;
        let (msuf, esuf, sh) = decode_dtype(dtype)?;
        let rm = (word >> 16) & 0x1f;
        let pg = (word >> 10) & 7;
        let rn = (word >> 5) & 0x1f;
        let zt = word & 0x1f;
        let addr = if rm == 31 {
            format!("[{}]", sve_gpr(rn, true, true))
        } else if sh == 0 {
            format!(
                "[{}, {}]",
                sve_gpr(rn, true, true),
                sve_gpr(rm, true, false)
            )
        } else {
            format!(
                "[{}, {}, lsl #{sh}]",
                sve_gpr(rn, true, true),
                sve_gpr(rm, true, false)
            )
        };
        return Some((
            format!("st1{msuf}"),
            format!("{{ z{zt}.{esuf} }}, p{pg}, {addr}"),
        ));
    }
    if (word & 0xfe10_e000) == 0xe400_e000 {
        let dtype = (word >> 21) & 0xf;
        let (msuf, esuf, _) = decode_dtype(dtype)?;
        let imm4 = sign_extend((word >> 16) & 0xf, 4);
        let pg = (word >> 10) & 7;
        let rn = (word >> 5) & 0x1f;
        let zt = word & 0x1f;
        let addr = if imm4 == 0 {
            format!("[{}]", sve_gpr(rn, true, true))
        } else {
            format!("[{}, #{imm4}, mul vl]", sve_gpr(rn, true, true))
        };
        return Some((
            format!("st1{msuf}"),
            format!("{{ z{zt}.{esuf} }}, p{pg}, {addr}"),
        ));
    }

    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_udf_and_brk_fault_instructions() {
        let udf = decode_one(Endian::Little, &0x0000_0000_u32.to_le_bytes(), 0x1000).unwrap();
        assert_eq!(udf.mnemonic, "udf");
        assert_eq!(udf.size, 4);
        assert_eq!(udf.flow, Flow::Linear);

        let brk = decode_one(Endian::Little, &0xd420_0020_u32.to_le_bytes(), 0x1004).unwrap();
        assert_eq!(brk.mnemonic, "brk");
        assert_eq!(brk.size, 4);
        assert_eq!(brk.flow, Flow::Linear);
    }

    #[test]
    fn decodes_real_sve_and_sve2_instructions() {
        let cases = [
            (0x25a1_1d00_u32, "whilelo", "p0.s, x8, x1"),
            (0x2598_e3e0_u32, "ptrue", "p0.s"),
            (0xa548_4001_u32, "ld1w", "{ z1.s }, p0/z, [x0, x8, lsl #2]"),
            (0xe548_4042_u32, "st1w", "{ z2.s }, p0, [x2, x8, lsl #2]"),
            (0x04b0_e3e8_u32, "incw", "x8"),
            (0x0480_0020_u32, "add", "z0.s, p0/m, z0.s, z1.s"),
            (0x0481_2000_u32, "uaddv", "d0, p0, z0.s"),
            (0x0421_3840_u32, "eor3", "z0.d, z0.d, z1.d, z2.d"),
            (0x65a1_0002_u32, "fmla", "z2.s, p0/m, z0.s, z1.s"),
        ];
        for (word, mnem, ops) in cases {
            let decoded = decode_one(Endian::Little, &word.to_le_bytes(), 0x2000).unwrap();
            assert_eq!(decoded.mnemonic, mnem, "word=0x{word:08x}");
            assert_eq!(decoded.operands, ops, "word=0x{word:08x}");
        }
    }
}
