#![forbid(unsafe_code)]

//! Pure-Rust Xtensa LX6/LX7 supplemental decoder covering instructions beyond the core
//! SLEIGH subset (`extui`, `bbci`/`bbsi`/`bbc`/`bbs`/`bany`/`bnone`/`ball`/`bnall`,
//! `beqi`/`bnei`/`blti`/`bgei`/`bltui`/`bgeui`, `movgez`/`movltz`/`moveqz`/`movnez`,
//! `sll`/`srl`/`sra`/`ssl`/`ssr`/`ssai`, `rsr`/`wsr`/`xsr`, `memw`/`isync`/`dsync`,
//! `break`/`break.n`, `loop`/`loopnez`/`loopgtz`, `mul16u`/`mul16s`,
//! `abs`/`min`/`max`/`minu`/`maxu`/`sext`/`clamps`, `quou`/`quos`/`remu`/`rems`).

use crate::decode::{Flow, Instruction};

const XTENSA_REGS: [&str; 16] = [
    "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7", "a8", "a9", "a10", "a11", "a12", "a13", "a14",
    "a15",
];

// B4CONST table for beqi/bnei/blti/bgei/bltui/bgeui
const B4CONST: [i32; 16] = [-1, 1, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256];
const B4CONSTU: [u32; 16] = [
    32768, 65536, 2, 3, 4, 5, 6, 7, 8, 10, 12, 16, 32, 64, 128, 256,
];

/// Decode Xtensa LX6/LX7 instructions not yet emitted by `xtensa.slaspec`.
pub fn decode_fallback(bytes: &[u8], address: u64) -> Option<Instruction> {
    let b0 = *bytes.first()?;
    let op0 = b0 & 0x0F;

    // Narrow 16-bit instructions (op0 in 0x8..=0xD)
    if (0x8..=0xD).contains(&op0) {
        let raw16 = u16::from_le_bytes(bytes.get(..2)?.try_into().ok()?);
        let t = ((raw16 >> 4) & 0x0F) as usize;
        let s = ((raw16 >> 8) & 0x0F) as usize;

        if op0 == 0xD && ((raw16 >> 12) & 0x0F) == 0xF {
            let (mnem, ops, flow) = match t {
                0 => ("ret.n", String::new(), Flow::Return),
                1 => ("retw.n", String::new(), Flow::Return),
                2 => ("break.n", format!("{s}"), Flow::Linear),
                3 => ("nop.n", String::new(), Flow::Linear),
                6 => ("ill.n", String::new(), Flow::Linear),
                _ => return None,
            };
            return Some(Instruction {
                address,
                size: 2,
                mnemonic: mnem.into(),
                operands: ops,
                flow,
                target: None,
                data_target: None,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
                structured: None,
            });
        }
        return None;
    }

    // Standard 24-bit instructions (op0 in 0..=7)
    let raw = bytes.get(..3)?;
    let w = u32::from(raw[0]) | (u32::from(raw[1]) << 8) | (u32::from(raw[2]) << 16);
    let t = ((w >> 4) & 0x0F) as usize;
    let s = ((w >> 8) & 0x0F) as usize;
    let r = ((w >> 12) & 0x0F) as usize;
    let op1 = (w >> 16) & 0x0F;
    let op2 = (w >> 20) & 0x0F;
    let imm8 = ((w >> 16) & 0xFF) as i8 as i64;
    let br_target = address.wrapping_add_signed(4 + imm8);
    let (rt, rs, rr) = (XTENSA_REGS[t], XTENSA_REGS[s], XTENSA_REGS[r]);

    let make = |mnem: &str, ops: String, flow: Flow, target: Option<u64>| Instruction {
        address,
        size: 3,
        mnemonic: mnem.into(),
        operands: ops,
        flow,
        target,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    };

    match op0 {
        0 => match (op2, op1) {
            (0, 0) => match (r, t) {
                (0, 0) if s == 0 => Some(make("ill", String::new(), Flow::Linear, None)),
                (1, _) => Some(make("movsp", format!("{rt}, {rs}"), Flow::Linear, None)),
                (2, _) if s == 0 => match t {
                    0 => Some(make("isync", String::new(), Flow::Linear, None)),
                    1 => Some(make("rsync", String::new(), Flow::Linear, None)),
                    2 => Some(make("esync", String::new(), Flow::Linear, None)),
                    3 => Some(make("dsync", String::new(), Flow::Linear, None)),
                    8 => Some(make("excw", String::new(), Flow::Linear, None)),
                    12 => Some(make("memw", String::new(), Flow::Linear, None)),
                    13 => Some(make("extw", String::new(), Flow::Linear, None)),
                    15 => Some(make("nop", String::new(), Flow::Linear, None)),
                    _ => None,
                },
                (3, 0) if s == 0 => Some(make("rfe", String::new(), Flow::Return, None)),
                (3, 1) => Some(make("rfi", format!("{s}"), Flow::Return, None)),
                (3, 4) if s == 0 => Some(make("rfwo", String::new(), Flow::Return, None)),
                (3, 5) if s == 0 => Some(make("rfwu", String::new(), Flow::Return, None)),
                (4, _) => Some(make("break", format!("{s}, {t}"), Flow::Linear, None)),
                (5, 0) if s == 0 => Some(make("syscall", String::new(), Flow::Linear, None)),
                (6, _) => Some(make("rsil", format!("{rt}, {s}"), Flow::Linear, None)),
                (7, 0) => Some(make("waiti", format!("{s}"), Flow::Linear, None)),
                _ => None,
            },
            (4, 0) => match r {
                0 if t == 0 => Some(make("ssr", rs.into(), Flow::Linear, None)),
                1 if t == 0 => Some(make("ssl", rs.into(), Flow::Linear, None)),
                2 if t == 0 => Some(make("ssa8l", rs.into(), Flow::Linear, None)),
                3 if t == 0 => Some(make("ssa8b", rs.into(), Flow::Linear, None)),
                4 => Some(make(
                    "ssai",
                    format!("{}", s | ((t & 1) << 4)),
                    Flow::Linear,
                    None,
                )),
                8 if s == 0 => Some(make(
                    "rotw",
                    format!("{}", ((t as i8) << 4) >> 4),
                    Flow::Linear,
                    None,
                )),
                14 => Some(make("nsa", format!("{rt}, {rs}"), Flow::Linear, None)),
                15 => Some(make("nsau", format!("{rt}, {rs}"), Flow::Linear, None)),
                _ => None,
            },
            (6, 0) if s == 1 => Some(make("abs", format!("{rr}, {rt}"), Flow::Linear, None)),
            (mask_m1, 4) | (mask_m1, 5) => {
                // extui r, t, shiftimm, maskimm
                let shift = s | (((op1 & 1) as usize) << 4);
                let mask = mask_m1 + 1;
                Some(make(
                    "extui",
                    format!("{rr}, {rt}, {shift}, {mask}"),
                    Flow::Linear,
                    None,
                ))
            }
            (8, 1) => Some(make("src", format!("{rr}, {rs}, {rt}"), Flow::Linear, None)),
            (9, 1) if s == 0 => Some(make("srl", format!("{rr}, {rt}"), Flow::Linear, None)),
            (10, 1) if t == 0 => Some(make("sll", format!("{rr}, {rs}"), Flow::Linear, None)),
            (11, 1) if s == 0 => Some(make("sra", format!("{rr}, {rt}"), Flow::Linear, None)),
            (12, 1) => Some(make(
                "mul16u",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (13, 1) => Some(make(
                "mul16s",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (6, 1) => {
                let sr = ((w >> 8) & 0xFF) as u8;
                Some(make("xsr", format!("{rt}, sr{sr}"), Flow::Linear, None))
            }
            (10, 2) => Some(make(
                "muluh",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (11, 2) => Some(make(
                "mulsh",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (12, 2) => Some(make(
                "quou",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (13, 2) => Some(make(
                "quos",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (14, 2) => Some(make(
                "remu",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (15, 2) => Some(make(
                "rems",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (0, 3) => {
                let sr = ((w >> 8) & 0xFF) as u8;
                Some(make("rsr", format!("{rt}, sr{sr}"), Flow::Linear, None))
            }
            (1, 3) => {
                let sr = ((w >> 8) & 0xFF) as u8;
                Some(make("wsr", format!("{rt}, sr{sr}"), Flow::Linear, None))
            }
            (2, 3) => Some(make(
                "sext",
                format!("{rr}, {rs}, {}", t + 7),
                Flow::Linear,
                None,
            )),
            (3, 3) => Some(make(
                "clamps",
                format!("{rr}, {rs}, {}", t + 7),
                Flow::Linear,
                None,
            )),
            (4, 3) => Some(make("min", format!("{rr}, {rs}, {rt}"), Flow::Linear, None)),
            (5, 3) => Some(make("max", format!("{rr}, {rs}, {rt}"), Flow::Linear, None)),
            (6, 3) => Some(make(
                "minu",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (7, 3) => Some(make(
                "maxu",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (8, 3) => Some(make(
                "moveqz",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (9, 3) => Some(make(
                "movnez",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (10, 3) => Some(make(
                "movltz",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (11, 3) => Some(make(
                "movgez",
                format!("{rr}, {rs}, {rt}"),
                Flow::Linear,
                None,
            )),
            (14, 3) => {
                let ur = (s << 4) | t;
                Some(make("rur", format!("{rr}, ur{ur}"), Flow::Linear, None))
            }
            (15, 3) => {
                let ur = (r << 4) | s;
                Some(make("wur", format!("{rt}, ur{ur}"), Flow::Linear, None))
            }
            (0, 9) => {
                let off = -64i32 + (r as i32) * 4;
                Some(make(
                    "l32e",
                    format!("{rt}, {rs}, {off}"),
                    Flow::Linear,
                    None,
                ))
            }
            (4, 9) => {
                let off = -64i32 + (r as i32) * 4;
                Some(make(
                    "s32e",
                    format!("{rt}, {rs}, {off}"),
                    Flow::Linear,
                    None,
                ))
            }
            _ => None,
        },
        2 => {
            let imm_off = ((w >> 16) & 0xFF) * 4;
            match r {
                0xB => Some(make(
                    "l32ai",
                    format!("{rt}, {rs}, {imm_off}"),
                    Flow::Linear,
                    None,
                )),
                0xE => Some(make(
                    "s32c1i",
                    format!("{rt}, {rs}, {imm_off}"),
                    Flow::Linear,
                    None,
                )),
                0xF => Some(make(
                    "s32ri",
                    format!("{rt}, {rs}, {imm_off}"),
                    Flow::Linear,
                    None,
                )),
                _ => None,
            }
        }
        6 => {
            let n2 = (w >> 4) & 0x03;
            let m2 = (w >> 6) & 0x03;
            match (n2, m2) {
                (2, _) => {
                    let mnem = match m2 {
                        0 => "beqi",
                        1 => "bnei",
                        2 => "blti",
                        3 => "bgei",
                        _ => unreachable!(),
                    };
                    Some(make(
                        mnem,
                        format!("{rs}, {}, 0x{br_target:x}", B4CONST[r]),
                        Flow::Conditional,
                        Some(br_target),
                    ))
                }
                (3, 1) => match r {
                    8 => Some(make(
                        "loop",
                        format!("{rs}, 0x{:x}", address + 4 + u64::from((w >> 16) & 0xFF)),
                        Flow::Linear,
                        Some(address + 4 + u64::from((w >> 16) & 0xFF)),
                    )),
                    9 => Some(make(
                        "loopnez",
                        format!("{rs}, 0x{:x}", address + 4 + u64::from((w >> 16) & 0xFF)),
                        Flow::Conditional,
                        Some(address + 4 + u64::from((w >> 16) & 0xFF)),
                    )),
                    10 => Some(make(
                        "loopgtz",
                        format!("{rs}, 0x{:x}", address + 4 + u64::from((w >> 16) & 0xFF)),
                        Flow::Conditional,
                        Some(address + 4 + u64::from((w >> 16) & 0xFF)),
                    )),
                    _ => None,
                },
                (3, 2) | (3, 3) => {
                    let mnem = if m2 == 2 { "bltui" } else { "bgeui" };
                    Some(make(
                        mnem,
                        format!("{rs}, {}, 0x{br_target:x}", B4CONSTU[r]),
                        Flow::Conditional,
                        Some(br_target),
                    ))
                }
                _ => None,
            }
        }
        7 => match r {
            0 => Some(make(
                "bnone",
                format!("{rs}, {rt}, 0x{br_target:x}"),
                Flow::Conditional,
                Some(br_target),
            )),
            4 => Some(make(
                "ball",
                format!("{rs}, {rt}, 0x{br_target:x}"),
                Flow::Conditional,
                Some(br_target),
            )),
            5 => Some(make(
                "bbc",
                format!("{rs}, {rt}, 0x{br_target:x}"),
                Flow::Conditional,
                Some(br_target),
            )),
            6 | 7 => {
                let bit = t | ((r & 1) << 4);
                Some(make(
                    "bbci",
                    format!("{rs}, {bit}, 0x{br_target:x}"),
                    Flow::Conditional,
                    Some(br_target),
                ))
            }
            8 => Some(make(
                "bany",
                format!("{rs}, {rt}, 0x{br_target:x}"),
                Flow::Conditional,
                Some(br_target),
            )),
            12 => Some(make(
                "bnall",
                format!("{rs}, {rt}, 0x{br_target:x}"),
                Flow::Conditional,
                Some(br_target),
            )),
            13 => Some(make(
                "bbs",
                format!("{rs}, {rt}, 0x{br_target:x}"),
                Flow::Conditional,
                Some(br_target),
            )),
            14 | 15 => {
                let bit = t | ((r & 1) << 4);
                Some(make(
                    "bbsi",
                    format!("{rs}, {bit}, 0x{br_target:x}"),
                    Flow::Conditional,
                    Some(br_target),
                ))
            }
            _ => None,
        },
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use crate::decode::{Decoder, Flow};
    use zeus_core::arch::{Architecture, Endian};

    fn dec(bytes: &[u8], addr: u64) -> crate::decode::Instruction {
        let mut d = Decoder::new(Architecture::Xtensa, Endian::Little).expect("xtensa decoder");
        d.decode_one(bytes, addr)
            .unwrap_or_else(|| panic!("failed to decode {bytes:02x?} at 0x{addr:x}"))
    }

    #[test]
    fn xtensa_core_encoding_reference_vectors() {
        // entry a1, 112 (36 e1 00), entry a1, 48 (36 61 00), entry a1, 176 (36 61 01)
        let e112 = dec(&[0x36, 0xe1, 0x00], 0x4204_f3a0);
        assert_eq!(e112.mnemonic, "entry");
        assert_eq!(e112.size, 3);
        let e48 = dec(&[0x36, 0x61, 0x00], 0x4037_689c);
        assert_eq!(e48.mnemonic, "entry");
        let e176 = dec(&[0x36, 0x61, 0x01], 0x4012_ffa8);
        assert_eq!(e176.mnemonic, "entry");

        // Verify SLEIGH lifts entry framesize as 112 (0x70), 48 (0x30), 176 (0xb0), NOT 0x800!
        let eng = crate::sleigh_registry::engine_for(Architecture::Xtensa).expect("xtensa sleigh");
        for (raw, expected_fs) in [
            ([0x36, 0xe1, 0x00], 112u64),
            ([0x36, 0x61, 0x00], 48u64),
            ([0x36, 0x61, 0x01], 176u64),
        ] {
            let lifted = eng
                .lift(&raw, 0x4000_0000, Some(Endian::Little), 0)
                .expect("lift entry");
            let saw_fs = lifted.ops.iter().any(|op| {
                matches!(
                    op,
                    zeus_sleigh::SleighPcodeOp::UserOp { name, inputs, .. }
                        if name == "xtensa_entry"
                            && inputs.iter().any(|v| v.offset == expected_fs)
                ) || matches!(
                    op,
                    zeus_sleigh::SleighPcodeOp::Copy { input, .. }
                        if input.offset == expected_fs
                ) || matches!(
                    op,
                    zeus_sleigh::SleighPcodeOp::Mul { lhs, rhs, .. }
                        if (lhs.offset * rhs.offset) == expected_fs
                )
            });
            assert!(
                saw_fs,
                "expected framesize {expected_fs} in {raw:02x?}: {:?}",
                lifted.ops
            );
        }

        // bltui a9, 2, +6 (b6 29 02) & bgeui a2, 2, +0x13 (f6 22 0f)
        let bltui = dec(&[0xb6, 0x29, 0x02], 0x4204_f3b9);
        assert_eq!(bltui.mnemonic, "bltui");
        assert_eq!(bltui.operands, "a9, 2, 0x4204f3bf");
        assert_eq!(bltui.flow, Flow::Conditional);
        assert_eq!(bltui.target, Some(0x4204_f3bf));

        let bgeui = dec(&[0xf6, 0x22, 0x0f], 0x4008_3efd);
        assert_eq!(bgeui.mnemonic, "bgeui");
        assert_eq!(bgeui.operands, "a2, 2, 0x40083f10");
        assert_eq!(bgeui.flow, Flow::Conditional);
        assert_eq!(bgeui.target, Some(0x4008_3f10));

        // BRI12 branches: beqz a10, +9 (16 5a 00), beqz a2, -40 (16 82 fd),
        // bnez a10, +11 (56 7a 00), bltz a10, +6 (96 2a 00), bgez a10, +24 (d6 4a 01)
        let beqz_p = dec(&[0x16, 0x5a, 0x00], 0x4008_3eb0);
        assert_eq!(beqz_p.mnemonic, "beqz");
        assert_eq!(beqz_p.target, Some(0x4008_3eb9));

        let beqz_n = dec(&[0x16, 0x82, 0xfd], 0x4008_3f06);
        assert_eq!(beqz_n.mnemonic, "beqz");
        assert_eq!(beqz_n.target, Some(0x4008_3ee2));

        let bnez = dec(&[0x56, 0x7a, 0x00], 0x4037_6964);
        assert_eq!(bnez.mnemonic, "bnez");
        assert_eq!(bnez.target, Some(0x4037_696f));

        let bltz = dec(&[0x96, 0x2a, 0x00], 0x4204_f461);
        assert_eq!(bltz.mnemonic, "bltz");
        assert_eq!(bltz.target, Some(0x4204_f467));

        let bgez = dec(&[0xd6, 0x4a, 0x01], 0x4204_f54f);
        assert_eq!(bgez.mnemonic, "bgez");
        assert_eq!(bgez.target, Some(0x4204_f567));

        // slli / srli / srai must use immediate shift counts, NOT registers a14/a12!
        for (raw, mnem) in [
            ([0x20, 0xaa, 0x11], "slli"), // slli a10, a10, 14
            ([0xe0, 0x32, 0x11], "slli"), // slli a3, a2, 2
            ([0x50, 0x58, 0x41], "srli"), // srli a5, a5, 8
            ([0x60, 0xb2, 0x21], "srai"), // srai a11, a6, 2
        ] {
            let insn = dec(&raw, 0x4000_0000);
            assert_eq!(insn.mnemonic, mnem, "raw={raw:02x?}");
            let lifted = eng
                .lift(&raw, 0x4000_0000, Some(Endian::Little), 0)
                .expect("lift shift");
            let bad_reg_read = lifted.ops.iter().any(|op| match op {
                zeus_sleigh::SleighPcodeOp::Sub { rhs, .. }
                | zeus_sleigh::SleighPcodeOp::Or { rhs, .. }
                | zeus_sleigh::SleighPcodeOp::LShr { rhs, .. }
                | zeus_sleigh::SleighPcodeOp::AShr { rhs, .. } => {
                    matches!(rhs.space, zeus_sleigh::SleighSpace::Register)
                        && matches!(rhs.name.as_deref(), Some("a12" | "a14" | "a5" | "a2"))
                }
                _ => false,
            });
            assert!(
                !bad_reg_read,
                "shift read register as immediate for {raw:02x?}: {:?}",
                lifted.ops
            );
        }

        // extui, memw, isync, rsync, wsr, rsr, wur, moveqz, beqi, bbsi, bbci, loop
        assert_eq!(dec(&[0xa0, 0xa0, 0xf5], 0x4000_0000).mnemonic, "extui");
        assert_eq!(
            dec(&[0xa0, 0xa0, 0xf5], 0x4000_0000).operands,
            "a10, a10, 16, 16"
        );
        assert_eq!(
            dec(&[0x30, 0x30, 0x74], 0x4000_0000).operands,
            "a3, a3, 0, 8"
        );
        assert_eq!(dec(&[0xc0, 0x20, 0x00], 0x4000_0000).mnemonic, "memw");
        assert_eq!(dec(&[0x00, 0x20, 0x00], 0x4000_0000).mnemonic, "isync");
        assert_eq!(dec(&[0x10, 0x20, 0x00], 0x4000_0000).mnemonic, "rsync");
        assert_eq!(dec(&[0x80, 0xe7, 0x13], 0x4000_0000).mnemonic, "wsr");
        assert_eq!(dec(&[0x80, 0xeb, 0x03], 0x4000_0000).mnemonic, "rsr");
        assert_eq!(dec(&[0x80, 0xe7, 0xf3], 0x4000_0000).mnemonic, "wur");
        assert_eq!(dec(&[0x60, 0x68, 0x83], 0x4000_0000).mnemonic, "moveqz");
        assert_eq!(dec(&[0x26, 0x57, 0x10], 0x4000_0000).mnemonic, "beqi");
        assert_eq!(dec(&[0xd7, 0xe8, 0x02], 0x4000_0000).mnemonic, "bbsi");
        assert_eq!(dec(&[0x37, 0x67, 0x02], 0x4000_0000).mnemonic, "bbci");
        let lp = dec(&[0x76, 0x88, 0x0a], 0x4000_0000);
        assert_eq!(lp.mnemonic, "loop");
        assert_eq!(lp.flow, Flow::Linear);

        // callx8 a8 (e0 08 00), callx4 a8 (d0 08 00), callx12 a8 (f0 08 00), callx0 a8 (c0 08 00), jx a0 (a0 00 00)
        assert_eq!(dec(&[0xe0, 0x08, 0x00], 0x4037_68ab).mnemonic, "callx8");
        assert_eq!(dec(&[0xd0, 0x08, 0x00], 0x4037_68ab).mnemonic, "callx4");
        assert_eq!(dec(&[0xf0, 0x08, 0x00], 0x4037_68ab).mnemonic, "callx12");
        assert_eq!(dec(&[0xc0, 0x08, 0x00], 0x4037_68ab).mnemonic, "callx0");
        assert_eq!(dec(&[0xa0, 0x00, 0x00], 0x4008_3f00).mnemonic, "jx");
    }
}
