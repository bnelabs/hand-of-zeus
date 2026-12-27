use crate::decode::{
    COMPACT_HAS_DATA_TARGET, COMPACT_HAS_TARGET, COMPACT_INDIRECT, COMPACT_INVALID, CompactInsn,
    Flow, Instruction, immediate,
};
use crate::structured::{CondCode, MemOp, OpKind, PrefixFlags, RegOp, ShiftExtend, StructuredInsn};
use disarm64::InsnOpcode;
use zeus_core::arch::Endian;

pub fn decode_one(endian: Endian, bytes: &[u8], address: u64) -> Option<Instruction> {
    let raw: [u8; 4] = bytes.get(..4)?.try_into().ok()?;
    let word = match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    };
    if word >> 16 == 0 {
        let imm = word & 0xffff;
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "udf".into(),
            operands: format!("#0x{imm:x}"),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: Some(StructuredInsn {
                opcode: "udf".into(),
                prefixes: PrefixFlags::default(),
                operands: vec![OpKind::Imm {
                    value: i64::from(imm),
                    bits: 16,
                    signed: false,
                }],
            }),
        });
    }
    let (mut mnemonic, mut operands, mut structured) = if ((word >> 25) & 0xf) == 0b0010 {
        if let Some((m, o, s)) = decode_sve_word(word) {
            (m, o, s)
        } else {
            let insn = disarm64::decoder::decode(word)?;
            let formatted = format!("{}", disarm64::InsnDisplay::display_at(&insn, address));
            let (m, o) = split_arm64(&formatted);
            let s = build_structured_arm64(word, address, &insn, &m);
            (m, o, s)
        }
    } else {
        let insn = disarm64::decoder::decode(word)?;
        let formatted = format!("{}", disarm64::InsnDisplay::display_at(&insn, address));
        if formatted.contains(":SVE_") || formatted.contains("<undefined>") {
            if let Some((m, o, s)) = decode_sve_word(word) {
                (m, o, s)
            } else {
                let (m, o) = split_arm64(&formatted);
                let s = build_structured_arm64(word, address, &insn, &m);
                (m, o, s)
            }
        } else {
            let (m, o) = split_arm64(&formatted);
            let s = build_structured_arm64(word, address, &insn, &m);
            (m, o, s)
        }
    };
    normalize_arm64_aliases(&mut mnemonic, &mut operands, &mut structured);
    let flow = classify_flow(&mnemonic);
    let target = if matches!(flow, Flow::Call | Flow::Conditional | Flow::Jump) {
        structured
            .operands
            .iter()
            .rev()
            .find_map(|op| match *op {
                OpKind::BranchTarget(t) => Some(t),
                _ => None,
            })
            .or_else(|| operands.rsplit(',').next().and_then(immediate))
    } else {
        None
    };
    let data_target = if matches!(mnemonic.as_str(), "adr" | "adrp")
        || (mnemonic.starts_with("ldr") && !operands.contains('['))
    {
        structured
            .operands
            .iter()
            .rev()
            .find_map(|op| match *op {
                OpKind::BranchTarget(t) => Some(t),
                _ => None,
            })
            .or_else(|| operands.rsplit(',').next().and_then(immediate))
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
        packet_flags: 0,
        sleigh: None,
        structured: Some(structured),
    })
}

/// Fast zero-allocation AArch64 compact section decoder.
/// Simultaneously extracts `(addr, target)` for `adrp` + `add` pairs into `adrp_refs`.
pub fn decode_compact_section(
    endian: Endian,
    bytes: &[u8],
    base_addr: u64,
    base_file_offset: u32,
    limit: usize,
    out: &mut Vec<CompactInsn>,
    adrp_refs: &mut Vec<(u64, u64)>,
) -> bool {
    let mut adrp_pages: [Option<(u64, u64)>; 31] = [None; 31];
    let mut offset = 0usize;
    while offset + 4 <= bytes.len() && out.len() < limit {
        let raw = [
            bytes[offset],
            bytes[offset + 1],
            bytes[offset + 2],
            bytes[offset + 3],
        ];
        let word = match endian {
            Endian::Little => u32::from_le_bytes(raw),
            Endian::Big => u32::from_be_bytes(raw),
        };
        let addr = base_addr + offset as u64;
        let foff = base_file_offset.saturating_add(offset as u32);
        let mut flow = Flow::Linear;
        let mut flags = 0u8;
        let mut target_or_data = 0u64;

        if word >> 16 == 0 {
            // udf #imm
        } else if (word & 0xFC00_0000) == 0x1400_0000 {
            flow = Flow::Jump;
            flags |= COMPACT_HAS_TARGET;
            target_or_data = addr.wrapping_add_signed(sign_extend_u64(word & 0x03FF_FFFF, 25) << 2);
        } else if (word & 0xFC00_0000) == 0x9400_0000 {
            flow = Flow::Call;
            flags |= COMPACT_HAS_TARGET;
            target_or_data = addr.wrapping_add_signed(sign_extend_u64(word & 0x03FF_FFFF, 25) << 2);
        } else if (word & 0xFF00_0010) == 0x5400_0000 || (word & 0x7E00_0000) == 0x3400_0000 {
            flow = Flow::Conditional;
            flags |= COMPACT_HAS_TARGET;
            target_or_data =
                addr.wrapping_add_signed(sign_extend_u64((word >> 5) & 0x7_FFFF, 18) << 2);
        } else if (word & 0x7E00_0000) == 0x3600_0000 {
            flow = Flow::Conditional;
            flags |= COMPACT_HAS_TARGET;
            target_or_data =
                addr.wrapping_add_signed(sign_extend_u64((word >> 5) & 0x3FFF, 13) << 2);
        } else if (word & 0xFFFF_FC1F) == 0xD61F_0000
            || (word & 0xFFFF_F81F) == 0xD61F_081F
            || (word & 0xFFFF_F800) == 0xD71F_0800
        {
            flow = Flow::Jump;
            flags |= COMPACT_INDIRECT;
        } else if (word & 0xFFFF_FC1F) == 0xD63F_0000
            || (word & 0xFFFF_F81F) == 0xD63F_081F
            || (word & 0xFFFF_F800) == 0xD73F_0800
        {
            flow = Flow::Call;
            flags |= COMPACT_INDIRECT;
        } else if (word & 0xFFFF_FC1F) == 0xD65F_0000
            || word == 0xD65F_0BFF
            || word == 0xD65F_0FFF
            || word == 0xD69F_03E0
            || word == 0xD69F_0BFF
            || word == 0xD69F_0FFF
        {
            flow = Flow::Return;
        } else if (word & 0x9F00_0000) == 0x1000_0000 {
            let imm21 = (((word >> 5) & 0x7_FFFF) << 2) | ((word >> 29) & 3);
            flags |= COMPACT_HAS_DATA_TARGET;
            target_or_data = addr.wrapping_add_signed(sign_extend_u64(imm21, 20));
            let rd = (word & 0x1F) as usize;
            if rd < 31 {
                adrp_pages[rd] = None;
            }
        } else if (word & 0x9F00_0000) == 0x9000_0000 {
            let imm21 = (((word >> 5) & 0x7_FFFF) << 2) | ((word >> 29) & 3);
            let page = (addr & !0xFFF).wrapping_add_signed(sign_extend_u64(imm21, 20) << 12);
            flags |= COMPACT_HAS_DATA_TARGET;
            target_or_data = page;
            let rd = (word & 0x1F) as usize;
            if rd < 31 {
                adrp_pages[rd] = Some((page, addr));
            }
        } else if (word & 0x3B00_0000) == 0x1800_0000 && (word & 0xFF00_0000) != 0xD800_0000 {
            flags |= COMPACT_HAS_DATA_TARGET;
            target_or_data =
                addr.wrapping_add_signed(sign_extend_u64((word >> 5) & 0x7_FFFF, 18) << 2);
            let rd = (word & 0x1F) as usize;
            if rd < 31 {
                adrp_pages[rd] = None;
            }
        } else if (word & 0xFFC0_0000) == 0x9100_0000 {
            // ADD Xd, Xn, #imm12 (sh == 0)
            let rn = ((word >> 5) & 0x1F) as usize;
            let rd = (word & 0x1F) as usize;
            let imm12 = u64::from((word >> 10) & 0xFFF);
            if rn < 31
                && let Some((page, origin)) = adrp_pages[rn]
                && addr.saturating_sub(origin) <= 24
                && let Some(resolved) = page.checked_add(imm12)
            {
                adrp_refs.push((addr, resolved));
            }
            if rd < 31 {
                adrp_pages[rd] = None;
            }
        } else {
            let rd = (word & 0x1F) as usize;
            if rd < 31 {
                adrp_pages[rd] = None;
            }
        }

        if flow != Flow::Linear {
            adrp_pages = [None; 31];
        }

        // Check for completely unimplemented encodings only if needed; for compact scan, mark UDF/unknown only on 0x0000xxxx?
        // Note: arm64::decode_one decodes 0x0000_xxxx as `udf` (valid Flow::Linear, not COMPACT_INVALID).
        let _ = COMPACT_INVALID;

        out.push(CompactInsn {
            address: addr,
            target_or_data,
            file_offset: foff,
            size: 4,
            flags: CompactInsn::encode_flow(flow) | flags,
            packet_flags: 0,
            aux: 0,
        });
        offset += 4;
    }
    offset == bytes.len()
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

fn normalize_arm64_aliases(
    mnemonic: &mut String,
    operands: &mut String,
    structured: &mut StructuredInsn,
) {
    if mnemonic == "ret" && operands == "x30" {
        operands.clear();
        structured.opcode = "ret".into();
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
        structured.opcode = mnemonic.clone();
        if matches!(structured.operands.first(), Some(OpKind::Reg(r)) if r.is_zero()) {
            structured.operands.remove(0);
        }
        return;
    }
    // orr rd, xzr|wzr, rm -> mov rd, rm
    if mnemonic == "orr" {
        let parts: Vec<&str> = operands.split(',').map(str::trim).collect();
        if parts.len() == 3 && matches!(parts[1], "xzr" | "wzr") {
            *mnemonic = "mov".into();
            *operands = format!("{}, {}", parts[0], parts[2]);
            structured.opcode = "mov".into();
            if structured.operands.len() >= 3
                && matches!(&structured.operands[1], OpKind::Reg(r) if r.is_zero())
            {
                structured.operands.remove(1);
            }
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
        structured.opcode = "mov".into();
        if matches!(
            structured.operands.last(),
            Some(OpKind::Shift(ShiftExtend::Lsl(0)))
        ) {
            structured.operands.pop();
        }
    }
}

#[inline]
fn bit_range(bits: u32, start: u32, width: u32) -> u32 {
    if width == 0 {
        0
    } else if width >= 32 {
        bits >> start
    } else {
        (bits >> start) & ((1 << width) - 1)
    }
}

#[inline]
fn bit_set(bits: u32, bit: u32) -> bool {
    (bits & (1 << bit)) != 0
}

#[inline]
fn sign_extend_u64(v: u32, top_bit: u8) -> i64 {
    let v = u64::from(v);
    let mask = 1u64 << top_bit;
    ((v ^ mask).wrapping_sub(mask)) as i64
}

fn arm64_cond_from_u32(c: u32) -> Option<CondCode> {
    Some(match c & 0xf {
        0 => CondCode::Eq,
        1 => CondCode::Ne,
        2 => CondCode::Cs,
        3 => CondCode::Cc,
        4 => CondCode::Mi,
        5 => CondCode::Pl,
        6 => CondCode::Vs,
        7 => CondCode::Vc,
        8 => CondCode::Hi,
        9 => CondCode::Ls,
        10 => CondCode::Ge,
        11 => CondCode::Lt,
        12 => CondCode::Gt,
        13 => CondCode::Le,
        14 => CondCode::Al,
        _ => return None,
    })
}

fn arm64_gpr_op(reg: u32, is_64: bool, with_zr: bool) -> RegOp {
    let idx = (reg & 0x1f) as u16;
    let bits = if is_64 { 64 } else { 32 };
    if idx == 31 {
        let name = if with_zr {
            if is_64 { "xzr" } else { "wzr" }
        } else if is_64 {
            "sp"
        } else {
            "wsp"
        };
        RegOp::new(name, if with_zr { 31 } else { 32 }, bits)
    } else {
        RegOp::new(format!("x{idx}"), idx, bits)
    }
}

fn arm64_fp_op(reg: u32, bits: u16) -> RegOp {
    let idx = (reg & 0x1f) as u16;
    RegOp::new(format!("v{idx}"), 64 + idx, bits)
}

fn decode_arm64_limm(byte_count: u32, n: u32, mut immr: u32, mut imms: u32) -> Option<u64> {
    let bit_count: u32;
    let mask: u64;
    if n != 0 {
        bit_count = 64;
        mask = !0;
    } else {
        bit_count = match imms {
            0x00..=0x1f => 32,
            0x20..=0x2f => {
                imms &= 0xf;
                16
            }
            0x30..=0x37 => {
                imms &= 0x7;
                8
            }
            0x38..=0x3b => {
                imms &= 0x3;
                4
            }
            0x3c..=0x3d => {
                imms &= 0x1;
                2
            }
            _ => return None,
        };
        mask = (1u64 << bit_count) - 1;
        immr &= bit_count - 1;
    }
    if bit_count > byte_count * 8 || imms == bit_count - 1 {
        return None;
    }
    let mut imm = (1u64 << (imms + 1)) - 1;
    if immr != 0 {
        imm = ((imm << (bit_count - immr)) & mask) | (imm >> immr);
    }
    let replicate: &[u64] = match bit_count {
        2 => &[2, 4, 8, 16, 32],
        4 => &[4, 8, 16, 32],
        8 => &[8, 16, 32],
        16 => &[16, 32],
        32 => &[32],
        _ => &[],
    };
    for &r in replicate {
        imm |= imm << r;
    }
    let high_mask = !0u64 << (byte_count * 4) << (byte_count * 4);
    Some(imm & !high_mask)
}

fn arm64_ldst_mem_bits(word: u32, class_str: &str) -> u16 {
    if class_str.starts_with("LDSTPAIR") || class_str == "LDSTNAPAIR_OFFS" {
        let opc = bit_range(word, 30, 2);
        let fp = bit_set(word, 26);
        if fp {
            return match opc {
                0 => 32,
                1 => 64,
                2 => 128,
                _ => 64,
            };
        }
        return if (opc & 2) != 0 { 64 } else { 32 };
    }
    let size = bit_range(word, 30, 2);
    let fp = bit_set(word, 26);
    if fp {
        let opc = bit_range(word, 22, 2);
        if opc >= 2 && size == 0 {
            128
        } else {
            8u16 << size
        }
    } else {
        8u16 << size
    }
}

fn build_structured_arm64(
    word: u32,
    pc: u64,
    insn: &disarm64::Opcode,
    display_mnemonic: &str,
) -> StructuredInsn {
    let def = insn.definition();
    let flags = def.flags.bits();
    let class_str: &'static str = def.class.into();
    let has_sf = (flags & (1 << 17)) != 0;
    let has_lds_22 = (flags & (1 << 5)) != 0;
    let has_lse_sz = (flags & (1 << 6)) != 0;
    let has_asimd_gpr_q = (flags & (1 << 1)) != 0;
    let has_fptype = (flags & (1 << 4)) != 0;
    let is_cond_mnem = (flags & (1 << 22)) != 0;

    let mut prefixes = PrefixFlags {
        sets_flags: matches!(
            display_mnemonic,
            "adds"
                | "subs"
                | "ands"
                | "bics"
                | "negs"
                | "ngcs"
                | "adcs"
                | "sbcs"
                | "cmp"
                | "cmn"
                | "tst"
                | "ccmp"
                | "ccmn"
                | "fcmp"
                | "fcmpe"
                | "fccmp"
                | "fccmpe"
        ),
        ..PrefixFlags::default()
    };

    if is_cond_mnem {
        prefixes.cond = arm64_cond_from_u32(bit_range(word, 0, 4));
    }

    let mut operands = Vec::with_capacity(def.operands.len());
    for (pos, op) in def.operands.iter().enumerate() {
        let kind_str: &'static str = op.kind.into();
        let is_int_reg = matches!(
            kind_str,
            "Rd" | "Rn"
                | "Rm"
                | "Rt"
                | "Rt2"
                | "Rs"
                | "Ra"
                | "Rt_LS64"
                | "Rt_SYS"
                | "LSE128_Rt"
                | "LSE128_Rt2"
                | "Rd_SP"
                | "Rn_SP"
                | "Rt_SP"
                | "Rm_SP"
                | "PAIRREG"
                | "PAIRREG_OR_XZR"
        );
        if is_int_reg {
            let with_zr = !matches!(kind_str, "Rd_SP" | "Rn_SP" | "Rt_SP" | "Rm_SP");
            let is_pair = matches!(kind_str, "PAIRREG" | "PAIRREG_OR_XZR");
            let src_op = if is_pair && pos > 0 {
                &def.operands[pos - 1]
            } else {
                op
            };
            let is_64 = if has_sf {
                bit_set(word, 31)
            } else if has_lds_22 {
                !bit_set(word, 22)
            } else if (has_lse_sz && matches!(kind_str, "Rt" | "Rs"))
                || (has_asimd_gpr_q && matches!(kind_str, "Rt" | "Rt2"))
                || (class_str == "ASIMDINS" && has_asimd_gpr_q)
            {
                bit_set(word, 30)
            } else if class_str == "TESTBRANCH" {
                bit_set(word, 31)
            } else if src_op.qualifiers.is_empty()
                || src_op
                    .qualifiers
                    .iter()
                    .all(|q| matches!(format!("{q:?}").as_str(), "X" | "SP"))
            {
                true
            } else if matches!(
                class_str,
                "LDST_IMM9" | "LDST_POS" | "LDST_REGOFF" | "LDST_UNPRIV" | "LDST_UNSCALED"
            ) {
                let size = bit_range(word, 30, 2);
                let opc1 = bit_set(word, 23);
                let opc0 = bit_set(word, 22);
                if !opc1 { size == 0b11 } else { !opc0 }
            } else {
                false
            };
            if let Some(bf) = src_op.bit_fields.first() {
                let mut reg_no = bit_range(word, u32::from(bf.lsb), u32::from(bf.width));
                if is_pair {
                    reg_no = reg_no.saturating_add(1) & 0x1f;
                }
                operands.push(OpKind::Reg(arm64_gpr_op(reg_no, is_64, with_zr)));
            }
            continue;
        }

        match kind_str {
            "X16" => {
                operands.push(OpKind::Reg(arm64_gpr_op(16, true, true)));
            }
            "Rm_EXT" => {
                let sf = bit_set(word, 31);
                let rm = bit_range(word, 16, 5);
                let option = bit_range(word, 13, 3);
                let imm3 = bit_range(word, 10, 3) as u8;
                let rn = bit_range(word, 5, 5);
                let rd = bit_range(word, 0, 5);
                let is_64 = sf && (option & 0b11) == 0b11;
                let reg = arm64_gpr_op(rm, is_64, true);
                let use_lsl = (rd == 31 || rn == 31) && option == if sf { 0b011 } else { 0b010 };
                if use_lsl {
                    if imm3 == 0 {
                        operands.push(OpKind::Reg(reg));
                    } else {
                        operands.push(OpKind::ShiftedReg {
                            reg,
                            shift: ShiftExtend::Lsl(imm3),
                        });
                    }
                } else {
                    let shift = match option {
                        0 => ShiftExtend::Uxtb(imm3),
                        1 => ShiftExtend::Uxth(imm3),
                        2 => ShiftExtend::Uxtw(imm3),
                        3 => ShiftExtend::Uxtx(imm3),
                        4 => ShiftExtend::Sxtb(imm3),
                        5 => ShiftExtend::Sxth(imm3),
                        6 => ShiftExtend::Sxtw(imm3),
                        _ => ShiftExtend::Sxtx(imm3),
                    };
                    operands.push(OpKind::ShiftedReg { reg, shift });
                }
            }
            "Rm_SFT" => {
                let sf = bit_set(word, 31);
                let rm = bit_range(word, 16, 5);
                let imm6 = bit_range(word, 10, 6) as u8;
                let shift_bits = bit_range(word, 22, 2);
                let reg = arm64_gpr_op(rm, sf, true);
                if imm6 == 0 && shift_bits == 0 {
                    operands.push(OpKind::Reg(reg));
                } else {
                    let shift = match shift_bits {
                        0 => ShiftExtend::Lsl(imm6),
                        1 => ShiftExtend::Lsr(imm6),
                        2 => ShiftExtend::Asr(imm6),
                        _ => ShiftExtend::Ror(imm6),
                    };
                    operands.push(OpKind::ShiftedReg { reg, shift });
                }
            }
            "Fd" | "Fn" | "Fm" | "Fa" | "Ft" | "Ft2" | "Sd" | "Sn" | "Sm" => {
                let reg_no = op.bit_fields.first().map_or(0, |bf| {
                    bit_range(word, u32::from(bf.lsb), u32::from(bf.width))
                });
                let fp_bits = if has_fptype {
                    match bit_range(word, 22, 2) {
                        0 => 32,
                        1 => 64,
                        3 => 16,
                        _ => 64,
                    }
                } else if matches!(
                    class_str,
                    "LDSTPAIR_OFF" | "LDSTNAPAIR_OFFS" | "LDSTPAIR_INDEXED" | "LOADLIT"
                ) {
                    match bit_range(word, 30, 2) {
                        0 => 32,
                        1 => 64,
                        2 => 128,
                        _ => 64,
                    }
                } else if matches!(
                    class_str,
                    "LDST_IMM9" | "LDST_POS" | "LDST_REGOFF" | "LDST_UNSCALED"
                ) {
                    arm64_ldst_mem_bits(word, class_str)
                } else {
                    64
                };
                operands.push(OpKind::Reg(arm64_fp_op(reg_no, fp_bits)));
            }
            "Vd" | "Vn" | "Vm" | "Va" => {
                let reg_no = op.bit_fields.first().map_or(0, |bf| {
                    bit_range(word, u32::from(bf.lsb), u32::from(bf.width))
                });
                let q = bit_set(word, 30);
                let vbits = if q || class_str == "ASIMDALL" && q {
                    128
                } else {
                    64
                };
                operands.push(OpKind::Reg(arm64_fp_op(reg_no, vbits)));
            }
            "AIMM" => {
                let shift = bit_range(word, 22, 2);
                let imm12 = i64::from(bit_range(word, 10, 12));
                operands.push(OpKind::Imm {
                    value: imm12,
                    bits: 12,
                    signed: false,
                });
                if shift == 1 {
                    operands.push(OpKind::Shift(ShiftExtend::Lsl(12)));
                }
            }
            "HALF" => {
                let hw = (bit_range(word, 21, 2) << 4) as u8;
                let imm16 = i64::from(bit_range(word, 5, 16));
                operands.push(OpKind::Imm {
                    value: imm16,
                    bits: 16,
                    signed: false,
                });
                if hw != 0 {
                    operands.push(OpKind::Shift(ShiftExtend::Lsl(hw)));
                }
            }
            "LIMM" => {
                let imms = bit_range(word, 10, 6);
                let immr = bit_range(word, 16, 6);
                let n = bit_range(word, 22, 1);
                let is_64 = bit_set(word, 31);
                let byte_count = if is_64 { 8 } else { 4 };
                if let Some(imm) = decode_arm64_limm(byte_count, n, immr, imms) {
                    operands.push(OpKind::Imm {
                        value: imm as i64,
                        bits: byte_count as u16 * 8,
                        signed: false,
                    });
                }
            }
            "IMMR" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 16, 6)),
                    bits: 6,
                    signed: false,
                });
            }
            "IMMS" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 10, 6)),
                    bits: 6,
                    signed: false,
                });
            }
            "BIT_NUM" => {
                let bit_num = (bit_range(word, 31, 1) << 5) | bit_range(word, 19, 5);
                operands.push(OpKind::Imm {
                    value: i64::from(bit_num),
                    bits: 6,
                    signed: false,
                });
            }
            "IMM0" => {
                operands.push(OpKind::Imm {
                    value: 0,
                    bits: 8,
                    signed: false,
                });
            }
            "IMM" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 10, 6)),
                    bits: 6,
                    signed: false,
                });
            }
            "CCMP_IMM" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 16, 5)),
                    bits: 5,
                    signed: false,
                });
            }
            "NZCV" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 0, 4)),
                    bits: 4,
                    signed: false,
                });
            }
            "EXCEPTION" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 5, 16)),
                    bits: 16,
                    signed: false,
                });
            }
            "UNDEFINED" => {
                operands.push(OpKind::Imm {
                    value: i64::from(bit_range(word, 0, 16)),
                    bits: 16,
                    signed: false,
                });
            }
            "COND" | "COND1" => {
                if let Some(c) = arm64_cond_from_u32(bit_range(word, 12, 4)) {
                    prefixes.cond = Some(c);
                    operands.push(OpKind::Special(c.suffix().to_owned()));
                }
            }
            "ADDR_PCREL9" => {
                let off = sign_extend_u64(bit_range(word, 5, 9), 8) << 2;
                operands.push(OpKind::BranchTarget(pc.wrapping_add_signed(off)));
            }
            "ADDR_PCREL14" => {
                let off = sign_extend_u64(bit_range(word, 5, 14), 13) << 2;
                operands.push(OpKind::BranchTarget(pc.wrapping_add_signed(off)));
            }
            "ADDR_PCREL19" => {
                let off = sign_extend_u64(bit_range(word, 5, 19), 18) << 2;
                operands.push(OpKind::BranchTarget(pc.wrapping_add_signed(off)));
            }
            "ADDR_PCREL21" => {
                let raw = (bit_range(word, 5, 19) << 2) | bit_range(word, 29, 2);
                let off = sign_extend_u64(raw, 20);
                operands.push(OpKind::BranchTarget(pc.wrapping_add_signed(off)));
            }
            "ADDR_ADRP" => {
                let raw = (bit_range(word, 5, 19) << 2) | bit_range(word, 29, 2);
                let off = sign_extend_u64(raw, 20) << 12;
                let base_pc = pc & !((1 << 12) - 1);
                operands.push(OpKind::BranchTarget(base_pc.wrapping_add_signed(off)));
            }
            "ADDR_PCREL26" => {
                let off = sign_extend_u64(bit_range(word, 0, 26), 25) << 2;
                operands.push(OpKind::BranchTarget(pc.wrapping_add_signed(off)));
            }
            "ADDR_SIMPLE" | "SIMD_ADDR_SIMPLE" => {
                let rn = bit_range(word, 5, 5);
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: 0,
                    seg: None,
                    bits: arm64_ldst_mem_bits(word, class_str),
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: false,
                }));
            }
            "ADDR_REGOFF" => {
                let option = bit_range(word, 13, 3);
                let size = bit_range(word, 30, 2);
                let shift_bit = bit_set(word, 12);
                let fp = bit_set(word, 26);
                let scale = if fp {
                    (bit_range(word, 23, 1) << 2) | size
                } else {
                    size
                } as u8;
                let is_64 = option == 0b011 || option == 0b111;
                let rn = bit_range(word, 5, 5);
                let rm = bit_range(word, 16, 5);
                let index_shift = match option {
                    0b010 => Some(ShiftExtend::Uxtw(if shift_bit { scale } else { 0 })),
                    0b011 => shift_bit.then_some(ShiftExtend::Lsl(scale)),
                    0b110 => Some(ShiftExtend::Sxtw(if shift_bit { scale } else { 0 })),
                    0b111 => Some(ShiftExtend::Sxtx(if shift_bit { scale } else { 0 })),
                    _ => None,
                };
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: Some(arm64_gpr_op(rm, is_64, true)),
                    scale: 1,
                    index_shift,
                    disp: 0,
                    seg: None,
                    bits: arm64_ldst_mem_bits(word, class_str),
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: false,
                }));
                break;
            }
            "ADDR_SIMM7" => {
                let opc = bit_range(word, 30, 2);
                let fp = bit_set(word, 26);
                let scale = if fp { 2 + opc } else { 2 + (opc >> 1) };
                let imm = sign_extend_u64(bit_range(word, 15, 7), 6) << scale;
                let rn = bit_range(word, 5, 5);
                let indexed = bit_set(word, 23);
                let pre = bit_set(word, 24);
                let is_post = indexed && !pre;
                let wb = indexed.then_some(imm);
                if indexed {
                    prefixes.writeback = true;
                    prefixes.post_index = is_post;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: if is_post { 0 } else { imm },
                    seg: None,
                    bits: arm64_ldst_mem_bits(word, class_str),
                    writeback_disp: wb,
                    is_post_index: is_post,
                    is_pc_relative: false,
                }));
            }
            "ADDR_SIMM9" | "ADDR_SIMM13" | "ADDR_OFFSET" => {
                let scale = if kind_str == "ADDR_SIMM13" { 4 } else { 0 };
                let imm = sign_extend_u64(bit_range(word, 12, 9), 8) << scale;
                let rn = bit_range(word, 5, 5);
                let offset_only = matches!(class_str, "LDST_UNPRIV" | "LDST_UNSCALED");
                let is_post = !offset_only && !bit_set(word, 11);
                let wb = (!offset_only).then_some(imm);
                if !offset_only {
                    prefixes.writeback = true;
                    prefixes.post_index = is_post;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: if is_post { 0 } else { imm },
                    seg: None,
                    bits: arm64_ldst_mem_bits(word, class_str),
                    writeback_disp: wb,
                    is_post_index: is_post,
                    is_pc_relative: false,
                }));
                if !offset_only {
                    break;
                }
            }
            "ADDR_UIMM12" => {
                let fp = bit_set(word, 26);
                let size = bit_range(word, 30, 2);
                let scale = if fp {
                    (bit_range(word, 23, 1) << 2) | size
                } else {
                    size
                };
                let uimm12 = i64::from(bit_range(word, 10, 12) << scale);
                let rn = bit_range(word, 5, 5);
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: uimm12,
                    seg: None,
                    bits: arm64_ldst_mem_bits(word, class_str),
                    writeback_disp: None,
                    is_post_index: false,
                    is_pc_relative: false,
                }));
            }
            "ADDR_SIMM10" => {
                let rn = bit_range(word, 5, 5);
                let pre = bit_set(word, 11);
                let s = bit_range(word, 22, 1);
                let imm10 = bit_range(word, 12, 9) | (s << 9);
                let simm = sign_extend_u64(imm10, 9) << 3;
                if pre {
                    prefixes.writeback = true;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: simm,
                    seg: None,
                    bits: 64,
                    writeback_disp: pre.then_some(simm),
                    is_post_index: false,
                    is_pc_relative: false,
                }));
            }
            "ADDR_SIMM11" => {
                let rn = bit_range(word, 5, 5);
                let simm = sign_extend_u64(bit_range(word, 15, 7), 6) << 4;
                let mode = bit_range(word, 23, 2);
                let is_post = mode == 0b01;
                let is_wb = matches!(mode, 0b01 | 0b11);
                if is_wb {
                    prefixes.writeback = true;
                    prefixes.post_index = is_post;
                }
                operands.push(OpKind::Mem(MemOp {
                    base: Some(arm64_gpr_op(rn, true, false)),
                    index: None,
                    scale: 1,
                    index_shift: None,
                    disp: if is_post { 0 } else { simm },
                    seg: None,
                    bits: 64,
                    writeback_disp: is_wb.then_some(simm),
                    is_post_index: is_post,
                    is_pc_relative: false,
                }));
            }
            _ => {
                operands.push(OpKind::Special(kind_str.to_owned()));
            }
        }
    }

    StructuredInsn {
        opcode: display_mnemonic.to_owned(),
        prefixes,
        operands,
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

fn decode_sve_word(word: u32) -> Option<(String, String, StructuredInsn)> {
    let (mnem, ops) = decode_sve_word_raw(word)?;
    let mut parsed_ops = Vec::new();
    for tok in crate::decode::split_operands(&ops) {
        let t = tok.trim();
        let inner = t.trim_start_matches('{').trim_end_matches('}').trim();
        if inner.starts_with('[') && inner.ends_with(']') {
            let mem_parts = crate::decode::split_operands(&inner[1..inner.len() - 1]);
            let base = mem_parts.first().and_then(|b| parse_sve_gpr_op(b));
            let index = mem_parts.get(1).and_then(|i| parse_sve_gpr_op(i));
            let disp = mem_parts
                .get(1)
                .and_then(|d| crate::decode::signed_immediate(d))
                .unwrap_or(0);
            parsed_ops.push(OpKind::Mem(MemOp {
                base,
                index,
                scale: 1,
                index_shift: None,
                disp,
                seg: None,
                bits: 512,
                writeback_disp: None,
                is_post_index: false,
                is_pc_relative: false,
            }));
        } else if let Some(r) = parse_sve_reg_op(inner) {
            parsed_ops.push(OpKind::Reg(r));
        } else if let Some(imm) = crate::decode::signed_immediate(inner) {
            parsed_ops.push(OpKind::Imm {
                value: imm,
                bits: 64,
                signed: imm < 0,
            });
        } else {
            parsed_ops.push(OpKind::Special(t.to_owned()));
        }
    }
    let structured = StructuredInsn {
        opcode: mnem.clone(),
        prefixes: PrefixFlags::default(),
        operands: parsed_ops,
    };
    Some((mnem, ops, structured))
}

fn parse_sve_gpr_op(tok: &str) -> Option<RegOp> {
    let t = tok.trim().to_ascii_lowercase();
    if t == "sp" {
        return Some(RegOp::new("sp", 32, 64));
    }
    if t == "xzr" {
        return Some(RegOp::new("xzr", 31, 64));
    }
    if let Some(n) = t.strip_prefix('x').and_then(|s| s.parse::<u16>().ok())
        && n < 31
    {
        return Some(RegOp::new(format!("x{n}"), n, 64));
    }
    if let Some(n) = t.strip_prefix('w').and_then(|s| s.parse::<u16>().ok())
        && n < 31
    {
        return Some(RegOp::new(format!("x{n}"), n, 32));
    }
    None
}

fn parse_sve_reg_op(tok: &str) -> Option<RegOp> {
    if let Some(gpr) = parse_sve_gpr_op(tok) {
        return Some(gpr);
    }
    let t = tok.trim().to_ascii_lowercase();
    let base = t.split(['.', '/']).next()?;
    if let Some(n) = base.strip_prefix('z').and_then(|s| s.parse::<u16>().ok())
        && n < 32
    {
        return Some(RegOp::new(format!("v{n}"), 64 + n, 512));
    }
    if let Some(n) = base.strip_prefix('p').and_then(|s| s.parse::<u16>().ok())
        && n < 16
    {
        return Some(RegOp::new(format!("p{n}"), 200 + n, 64));
    }
    if let Some((prefix, bits)) = [("b", 8), ("h", 16), ("s", 32), ("d", 64), ("q", 128)]
        .into_iter()
        .find_map(|(p, b)| base.strip_prefix(p).map(|rest| (rest, b)))
        && let Ok(n) = prefix.parse::<u16>()
        && n < 32
    {
        return Some(RegOp::new(format!("v{n}"), 64 + n, bits));
    }
    None
}

fn decode_sve_word_raw(word: u32) -> Option<(String, String)> {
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

    #[test]
    fn compact_decoder_matches_decode_one_on_arm64() {
        let words: &[u32] = &[
            0xD503_201F, // nop
            0x9400_0008, // bl +0x20
            0x1400_0004, // b +0x10
            0x5400_0040, // b.eq +8
            0xB400_0040, // cbz x0, +8
            0x3600_0040, // tbz w0, #0, +8
            0xD61F_0100, // br x8
            0xD63F_0100, // blr x8
            0xD65F_03C0, // ret
            0x9000_0021, // adrp x1, ...
            0x9100_4021, // add x1, x1, #0x10
            0x5800_0082, // ldr x2, +0x10
            0x1000_0043, // adr x3, +8
        ];
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for &w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let base = 0x10_0000u64;
        let mut compact = Vec::new();
        let mut adrp_refs = Vec::new();
        assert!(decode_compact_section(
            Endian::Little,
            &bytes,
            base,
            0x400,
            1000,
            &mut compact,
            &mut adrp_refs,
        ));
        assert_eq!(compact.len(), words.len());
        assert_eq!(adrp_refs.len(), 1);
        assert_eq!(adrp_refs[0].0, base + 10 * 4);
        let expected_page = ((base + 9 * 4) & !0xFFF) + 0x4000;
        assert_eq!(adrp_refs[0].1, expected_page + 0x10);

        for (idx, c) in compact.iter().enumerate() {
            let full = decode_one(Endian::Little, &bytes[idx * 4..], c.address).unwrap();
            assert_eq!(c.size, full.size, "idx={idx}");
            assert_eq!(c.flow(), full.flow, "idx={idx} ({})", full.mnemonic);
            assert_eq!(c.target(), full.target, "idx={idx} ({})", full.mnemonic);
            assert_eq!(
                c.data_target(),
                full.data_target,
                "idx={idx} ({})",
                full.mnemonic
            );
            assert_eq!(
                c.is_indirect(),
                matches!(full.flow, Flow::Jump | Flow::Call)
                    && full.target.is_none()
                    && !full.operands.trim().is_empty(),
                "idx={idx} ({})",
                full.mnemonic
            );
        }
    }
}
