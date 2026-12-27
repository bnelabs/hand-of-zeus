#![forbid(unsafe_code)]

//! Pure-Rust Qualcomm Hexagon (`QDSP6` V4–V68+) VLIW instruction decoder.
//!
//! Handles 32-bit VLIW packet boundaries (`bits[15:14]` parse bits: `0b00` duplex,
//! `0b01` in-packet, `0b10` `endloop0`/`endloop1`, `0b11` packet end), `immext`
//! 26-bit constant extenders, packet-start-relative (`pkt_pc`) branches/calls/loops,
//! duplex sub-instructions (`L1`/`L2`/`S1`/`S2`/`A`), predicates (`p0..p3`), `.new`
//! forwarding, hardware loops (`loop0`/`loop1`), `allocframe`/`deallocframe`/
//! `dealloc_return`, and full Clang `-O2` scalar/ALU/shift/bitfield/multiply/mem ops.

use crate::decode::{
    Flow, Instruction, PKT_DUPLEX, PKT_END, PKT_ENDLOOP0, PKT_ENDLOOP1, PKT_START,
};

/// Per-stream VLIW packet & constant-extender state for linear Hexagon decoding.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct HexagonPacketState {
    pub packet_start: Option<u64>,
    pub immext: Option<u32>,
    pub word_idx: u8,
    pub endloop0: bool,
    pub endloop1: bool,
    /// Tracks destination registers produced by earlier slots in the current packet
    /// (`(slot_index_within_packet, reg_name)`), used to resolve `.new` store `Nt.new`.
    pub slot_dests: [Option<&'static str>; 4],
    pub slot_count: u8,
}

#[inline]
fn sign_extend(val: u32, bits: u32) -> i64 {
    let shift = 64 - bits;
    ((i64::from(val)) << shift) >> shift
}

#[inline]
fn reg_name(idx: u32) -> &'static str {
    const NAMES: [&str; 32] = [
        "r0", "r1", "r2", "r3", "r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "r12", "r13",
        "r14", "r15", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "r26",
        "r27", "r28", "r29", "r30", "r31",
    ];
    NAMES[(idx & 31) as usize]
}

#[inline]
fn reg_pair_name(idx: u32) -> &'static str {
    const PAIRS: [&str; 16] = [
        "r1:0", "r3:2", "r5:4", "r7:6", "r9:8", "r11:10", "r13:12", "r15:14", "r17:16", "r19:18",
        "r21:20", "r23:22", "r25:24", "r27:26", "r29:28", "r31:30",
    ];
    PAIRS[((idx >> 1) & 15) as usize]
}

#[inline]
fn sub_reg_name(idx4: u32) -> &'static str {
    // Hexagon duplex 4-bit register encoding: 0..7 => r0..r7, 8..15 => r16..r23.
    let full = if (idx4 & 0x8) != 0 {
        16 + (idx4 & 0x7)
    } else {
        idx4 & 0x7
    };
    reg_name(full)
}

#[inline]
fn sub_pair_name(idx3: u32) -> &'static str {
    let full = if (idx3 & 0x4) != 0 {
        16 + ((idx3 & 0x3) * 2)
    } else {
        (idx3 & 0x3) * 2
    };
    reg_pair_name(full)
}

#[inline]
fn pred_name(idx: u32) -> &'static str {
    const PREDS: [&str; 4] = ["p0", "p1", "p2", "p3"];
    PREDS[(idx & 3) as usize]
}

#[inline]
fn ctrl_reg_name(idx: u32) -> &'static str {
    match idx & 31 {
        0 => "sa0",
        1 => "lc0",
        2 => "sa1",
        3 => "lc1",
        4 => "p3:0",
        6 => "m0",
        7 => "m1",
        8 => "usr",
        9 => "pc",
        10 => "ugp",
        11 => "gp",
        12 => "cs0",
        13 => "cs1",
        _ => "cr",
    }
}

#[inline]
fn apply_immext_signed(ext: Option<u32>, raw: u32, bits: u32) -> i64 {
    if let Some(upper) = ext {
        let combined = (upper & !0x3F) | (raw & 0x3F);
        i64::from(combined as i32)
    } else {
        sign_extend(raw, bits)
    }
}

#[inline]
fn apply_immext_u32(ext: Option<u32>, raw: u32) -> u32 {
    if let Some(upper) = ext {
        (upper & !0x3F) | (raw & 0x3F)
    } else {
        raw
    }
}

#[inline]
fn pkt_rel_branch_target(pkt_pc: u64, ext: Option<u32>, raw_words: u32, bits: u32) -> u64 {
    if let Some(upper) = ext {
        let byte_off = ((upper & !0x3F) | (raw_words & 0x3F)) as i32;
        pkt_pc.wrapping_add_signed(i64::from(byte_off))
    } else {
        let delta_bytes = sign_extend(raw_words, bits).saturating_mul(4);
        pkt_pc.wrapping_add_signed(delta_bytes)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum SubClass {
    L1,
    L2,
    S1,
    S2,
    A,
}

fn duplex_subclasses(iclass: u32) -> (SubClass, SubClass) {
    // Returns (slot0_class, slot1_class).
    match iclass & 0xF {
        0 => (SubClass::L1, SubClass::L1),
        1 => (SubClass::L2, SubClass::L1),
        2 => (SubClass::L2, SubClass::L2),
        3 => (SubClass::A, SubClass::A),
        4 => (SubClass::L1, SubClass::A),
        5 => (SubClass::L2, SubClass::A),
        6 => (SubClass::S1, SubClass::A),
        7 => (SubClass::S2, SubClass::A),
        8 => (SubClass::S1, SubClass::L1),
        9 => (SubClass::S1, SubClass::L2),
        10 => (SubClass::S1, SubClass::S1),
        11 => (SubClass::S2, SubClass::S1),
        12 => (SubClass::S2, SubClass::L1),
        13 => (SubClass::S2, SubClass::L2),
        14 => (SubClass::S2, SubClass::S2),
        _ => (SubClass::A, SubClass::A),
    }
}

fn format_signed_hex(v: i64) -> String {
    if v < 0 {
        format!("#-0x{:x}", v.unsigned_abs())
    } else {
        format!("#0x{v:x}")
    }
}

fn decode_sub_insn(class: SubClass, slot: u16, ext: Option<u32>) -> (String, Flow, bool) {
    let s = u32::from(slot & 0x1FFF);
    match class {
        SubClass::L2 => {
            if s == 0x1FC0 {
                return ("jumpr r31".into(), Flow::Return, true);
            }
            if matches!(s, 0x1FC4 | 0x1FC5 | 0x1FC6 | 0x1FC7 | 0x1FCE | 0x1FCF) {
                let neg = (s & 1) != 0;
                let pnew = (s & 2) != 0;
                let taken = (s & 8) != 0;
                let cond = match (neg, pnew) {
                    (false, false) => "p0",
                    (true, false) => "!p0",
                    (false, true) => "p0.new",
                    (true, true) => "!p0.new",
                };
                let hint = if pnew {
                    if taken { ":t" } else { ":nt" }
                } else {
                    ""
                };
                return (
                    format!("if ({cond}) jumpr{hint} r31"),
                    Flow::Conditional,
                    true,
                );
            }
            if s == 0x1F00 {
                return ("deallocframe".into(), Flow::Linear, false);
            }
            if s == 0x1F40 {
                return ("dealloc_return".into(), Flow::Return, true);
            }
            if (s & 0x1FF0) == 0x1F40 && matches!(s & 0xF, 4..=7 | 12..=15) {
                let neg = (s & 1) != 0;
                let pnew = (s & 2) != 0;
                let cond = match (neg, pnew) {
                    (false, false) => "p0",
                    (true, false) => "!p0",
                    (false, true) => "p0.new",
                    (true, true) => "!p0.new",
                };
                return (
                    format!("if ({cond}) dealloc_return"),
                    Flow::Conditional,
                    true,
                );
            }
            let op_hi = (s >> 9) & 0xF;
            let rd4 = s & 0xF;
            let rs4 = (s >> 4) & 0xF;
            let u4 = (s >> 8) & 0xF;
            match op_hi {
                0..=3 => {
                    // SL2_loadrh: bits[10:8] = u3:1? Wait: bit[12:10] = 000/001 => loadrh/loadrb
                    let u3 = (s >> 8) & 0x7;
                    if (s >> 11) == 0 {
                        // SL2_loadrh (bit[10] == 0: memh, wait bit[9]==1 memh, bit[9]==0 memh)
                        if (s & 0x0400) != 0 {
                            let off = (s >> 8) & 0x3;
                            return (
                                format!(
                                    "{} = memrb({}+#0x{:x})",
                                    sub_reg_name(rd4),
                                    sub_reg_name(rs4),
                                    off
                                )
                                .replace("memrb", "memb"),
                                Flow::Linear,
                                false,
                            );
                        }
                        return (
                            format!(
                                "{} = memh({}+#0x{:x})",
                                sub_reg_name(rd4),
                                sub_reg_name(rs4),
                                u3 * 2
                            ),
                            Flow::Linear,
                            false,
                        );
                    }
                    let u5 = (s >> 4) & 0x1F;
                    (
                        format!("{} = memw(r29+#0x{:x})", sub_reg_name(rd4), u5 * 4),
                        Flow::Linear,
                        false,
                    )
                }
                4..=7 => {
                    // SL2_loaduh / SL2_loadw_sp
                    let u3 = (s >> 8) & 0x7;
                    (
                        format!(
                            "{} = memuh({}+#0x{:x})",
                            sub_reg_name(rd4),
                            sub_reg_name(rs4),
                            u3 * 2
                        ),
                        Flow::Linear,
                        false,
                    )
                }
                0xC..=0xE => {
                    let u5 = (s >> 4) & 0x1F;
                    (
                        format!("{} = memw(r29+#0x{:x})", sub_reg_name(rd4), u5 * 4),
                        Flow::Linear,
                        false,
                    )
                }
                0xF => {
                    let u5 = (s >> 3) & 0x1F;
                    let rd3 = s & 7;
                    (
                        format!("{} = memd(r29+#0x{:x})", sub_pair_name(rd3), u5 * 8),
                        Flow::Linear,
                        false,
                    )
                }
                _ => (
                    format!(
                        "{} = memw({}+#0x{:x})",
                        sub_reg_name(rd4),
                        sub_reg_name(rs4),
                        u4 * 4
                    ),
                    Flow::Linear,
                    false,
                ),
            }
        }
        SubClass::L1 => {
            let rd4 = s & 0xF;
            let rs4 = (s >> 4) & 0xF;
            let u4 = (s >> 8) & 0xF;
            let is_byte = (s & 0x1000) != 0;
            if is_byte {
                (
                    format!(
                        "{} = memub({}+#0x{:x})",
                        sub_reg_name(rd4),
                        sub_reg_name(rs4),
                        u4
                    ),
                    Flow::Linear,
                    false,
                )
            } else {
                (
                    format!(
                        "{} = memw({}+#0x{:x})",
                        sub_reg_name(rd4),
                        sub_reg_name(rs4),
                        u4 * 4
                    ),
                    Flow::Linear,
                    false,
                )
            }
        }
        SubClass::S2 => {
            if (s & 0x1E00) == 0x1C00 {
                let u5 = (s >> 4) & 0x1F;
                return (format!("allocframe(#0x{:x})", u5 * 8), Flow::Linear, false);
            }
            if (s & 0x1E00) == 0x0A00 {
                // SS2_stored_sp: memd(r29+#s6:3) = Rtt
                let rs3 = s & 7;
                let s6 = sign_extend((s >> 3) & 0x3F, 6);
                return (
                    format!(
                        "memd(r29+{}) = {}",
                        format_signed_hex(s6 * 8),
                        sub_pair_name(rs3)
                    ),
                    Flow::Linear,
                    false,
                );
            }
            if (s & 0x1C00) == 0x0000 {
                // SS2_storeh(Rs, #u3:1, Rt)
                let rt4 = s & 0xF;
                let rs4 = (s >> 4) & 0xF;
                let u3 = (s >> 8) & 0x7;
                return (
                    format!(
                        "memh({}+#0x{:x}) = {}",
                        sub_reg_name(rs4),
                        u3 * 2,
                        sub_reg_name(rt4)
                    ),
                    Flow::Linear,
                    false,
                );
            }
            if (s & 0x1800) == 0x1000 && (s & 0x0400) == 0 {
                // SS2_storewi0 / storebi0 / storewi1 / storebi1
                let rs4 = (s >> 4) & 0xF;
                let u4 = s & 0xF;
                let is_byte = (s & 0x0200) != 0;
                let val = if (s & 0x0100) != 0 { 1 } else { 0 };
                if is_byte {
                    return (
                        format!("memb({}+#0x{:x}) = #{val}", sub_reg_name(rs4), u4),
                        Flow::Linear,
                        false,
                    );
                }
                return (
                    format!("memw({}+#0x{:x}) = #{val}", sub_reg_name(rs4), u4 * 4),
                    Flow::Linear,
                    false,
                );
            }
            let rt4 = s & 0xF;
            let u5 = (s >> 4) & 0x1F;
            (
                format!("memw(r29+#0x{:x}) = {}", u5 * 4, sub_reg_name(rt4)),
                Flow::Linear,
                false,
            )
        }
        SubClass::S1 => {
            let rt4 = s & 0xF;
            let rs4 = (s >> 4) & 0xF;
            let u4 = (s >> 8) & 0xF;
            let is_byte = (s & 0x1000) != 0;
            if is_byte {
                (
                    format!(
                        "memb({}+#0x{:x}) = {}",
                        sub_reg_name(rs4),
                        u4,
                        sub_reg_name(rt4)
                    ),
                    Flow::Linear,
                    false,
                )
            } else {
                (
                    format!(
                        "memw({}+#0x{:x}) = {}",
                        sub_reg_name(rs4),
                        u4 * 4,
                        sub_reg_name(rt4)
                    ),
                    Flow::Linear,
                    false,
                )
            }
        }
        SubClass::A => {
            let rd4 = s & 0xF;
            let rd = sub_reg_name(rd4);
            if (s >> 11) == 0 {
                // SA1_addi: Rd = add(Rd, #s7)
                let s7 = (s >> 4) & 0x7F;
                let imm = apply_immext_signed(ext, s7, 7);
                return (
                    format!("{rd} = add({rd},{})", format_signed_hex(imm)),
                    Flow::Linear,
                    false,
                );
            }
            let hi4 = s >> 9; // bits[12:9]
            let rs4 = (s >> 4) & 0xF;
            let rs = sub_reg_name(rs4);
            match hi4 {
                4 | 5 => {
                    // SA1_seti: Rd = #u6
                    let u6 = (s >> 4) & 0x3F;
                    (format!("{rd} = #0x{u6:x}"), Flow::Linear, false)
                }
                6 => {
                    // SA1_addsp: Rd = add(r29, #u5:2)
                    let u5 = (s >> 4) & 0x1F;
                    (
                        format!("{rd} = add(r29,#0x{:x})", u5 * 4),
                        Flow::Linear,
                        false,
                    )
                }
                8 => {
                    if (s & 0x0100) != 0 {
                        (format!("{rd} = add({rs},#1)"), Flow::Linear, false)
                    } else {
                        (format!("{rd} = {rs}"), Flow::Linear, false)
                    }
                }
                9 => {
                    if (s & 0x0100) != 0 {
                        (format!("{rd} = add({rs},#-1)"), Flow::Linear, false)
                    } else {
                        (format!("{rd} = sub(#0,{rs})"), Flow::Linear, false)
                    }
                }
                10 => match (s >> 8) & 1 {
                    0 => (format!("{rd} = sxth({rs})"), Flow::Linear, false),
                    _ => (format!("{rd} = sxtb({rs})"), Flow::Linear, false),
                },
                11 => match (s >> 8) & 1 {
                    0 => (format!("{rd} = zxth({rs})"), Flow::Linear, false),
                    _ => (format!("{rd} = and({rs},#0xff)"), Flow::Linear, false),
                },
                12 => {
                    if (s & 0x0100) == 0 {
                        (format!("{rd} = add({rd},{rs})"), Flow::Linear, false)
                    } else {
                        // SA1_cmpeqi: p0 = cmp.eq(Rs, #u2)
                        let u2 = s & 0x3;
                        (format!("p0 = cmp.eq({rs},#0x{u2:x})"), Flow::Linear, false)
                    }
                }
                13 => {
                    if (s & 0x0100) == 0 {
                        (format!("{rd} = #-0x1"), Flow::Linear, false)
                    } else {
                        let cond = match (s >> 6) & 3 {
                            0 => "p0",
                            1 => "!p0",
                            2 => "p0.new",
                            _ => "!p0.new",
                        };
                        (format!("if ({cond}) {rd} = #0x0"), Flow::Linear, false)
                    }
                }
                14 | 15 => {
                    let r_pair = sub_pair_name(s & 7);
                    if (s & 0x0100) == 0 {
                        let u2_hi = (s >> 3) & 3;
                        let u2_lo = (s >> 5) & 3;
                        (
                            format!("{r_pair} = combine(#0x{u2_hi:x},#0x{u2_lo:x})"),
                            Flow::Linear,
                            false,
                        )
                    } else if (s & 0x0008) == 0 {
                        (format!("{r_pair} = combine(#0,{rs})"), Flow::Linear, false)
                    } else {
                        (format!("{r_pair} = combine({rs},#0)"), Flow::Linear, false)
                    }
                }
                _ => (format!("{rd} = add({rd},{rs})"), Flow::Linear, false),
            }
        }
    }
}

fn append_endloop_tag(operands: &mut String, state: &HexagonPacketState) {
    if state.endloop0 {
        operands.push_str(" :endloop0");
    }
    if state.endloop1 {
        operands.push_str(" :endloop1");
    }
}

fn record_slot_dest(state: &mut HexagonPacketState, dst: &'static str) {
    let idx = usize::from(state.slot_count);
    if idx < state.slot_dests.len() {
        state.slot_dests[idx] = Some(dst);
    }
    state.slot_count = state.slot_count.saturating_add(1);
}

fn resolve_new_reg(state: &HexagonPacketState, nt_field: u32) -> String {
    let dist = ((nt_field >> 1) & 0x3) as usize;
    let cur = usize::from(state.slot_count);
    if dist >= 1
        && cur >= dist
        && let Some(r) = state.slot_dests.get(cur - dist).copied().flatten()
    {
        return format!("{r}.new");
    }
    format!("r{}.new", nt_field & 7)
}

/// Decode one 32-bit little-endian Hexagon VLIW instruction word at `address`.
pub fn decode_one(
    bytes: &[u8],
    address: u64,
    state: &mut HexagonPacketState,
) -> Option<Instruction> {
    if bytes.len() < 4 {
        return None;
    }
    let w = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    if w == 0x0000_0000 {
        *state = HexagonPacketState::default();
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: ".word".into(),
            operands: "0x00000000".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: PKT_START | PKT_END,
            sleigh: None,
            structured: None,
        });
    }

    // If caller jumped to a non-contiguous address without finishing the prior packet, reset.
    if let Some(pkt_start) = state.packet_start {
        let expected = pkt_start.wrapping_add(u64::from(state.word_idx) * 4);
        if expected != address {
            *state = HexagonPacketState::default();
        }
    }

    let pp = (w >> 14) & 0x3;
    let pkt_pc = state.packet_start.unwrap_or(address);
    if state.packet_start.is_none() {
        state.packet_start = Some(address);
        state.word_idx = 0;
        state.endloop0 = false;
        state.endloop1 = false;
        state.slot_dests = [None; 4];
        state.slot_count = 0;
    }
    let cur_word_idx = state.word_idx;
    let mut pkt_flags = if cur_word_idx == 0 { PKT_START } else { 0 };

    if pp == 0b10 {
        if cur_word_idx == 0 {
            state.endloop0 = true;
        } else if cur_word_idx == 1 {
            state.endloop1 = true;
        }
    }

    // Duplex instruction (`pp == 0b00`): encodes two sub-instructions and always ends packet.
    if pp == 0b00 {
        let ext = state.immext.take();
        let duplex_iclass = (((w >> 29) & 0x7) << 1) | ((w >> 13) & 0x1);
        let (c0, c1) = duplex_subclasses(duplex_iclass);
        let s1 = ((w >> 16) & 0x1FFF) as u16;
        let s0 = (w & 0x1FFF) as u16;
        // Hexagon ISA: immext extends slot 1 (s1) only, never slot 0 (s0).
        let (txt1, flow1, _) = decode_sub_insn(c1, s1, ext);
        let (txt0, flow0, _) = decode_sub_insn(c0, s0, None);
        let flow = if flow0 != Flow::Linear { flow0 } else { flow1 };
        let mnemonic = if txt0 == "dealloc_return" {
            "dealloc_return".to_string()
        } else if txt0.starts_with("jumpr ") {
            "jumpr".to_string()
        } else if txt0.starts_with("allocframe(") {
            "allocframe".to_string()
        } else {
            "duplex".to_string()
        };
        let mut operands = format!("{txt1}; {txt0}");
        append_endloop_tag(&mut operands, state);
        pkt_flags |= PKT_END | PKT_DUPLEX;
        if state.endloop0 {
            pkt_flags |= PKT_ENDLOOP0;
        }
        if state.endloop1 {
            pkt_flags |= PKT_ENDLOOP1;
        }
        *state = HexagonPacketState::default();
        return Some(Instruction {
            address,
            size: 4,
            mnemonic,
            operands,
            flow,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: pkt_flags,
            sleigh: None,
            structured: None,
        });
    }

    let packet_ends = pp == 0b11;
    let iclass = (w >> 28) & 0xF;

    // Constant extender (`immext`): applies to the next instruction in the same packet.
    if iclass == 0x0 {
        let ext_val = (((w >> 16) & 0xFFF) << 20) | ((w & 0x3FFF) << 6);
        state.immext = Some(ext_val);
        let operands = format!("#0x{ext_val:x}");
        if packet_ends {
            pkt_flags |= PKT_END;
            if state.endloop0 {
                pkt_flags |= PKT_ENDLOOP0;
            }
            if state.endloop1 {
                pkt_flags |= PKT_ENDLOOP1;
            }
            *state = HexagonPacketState::default();
        } else {
            state.word_idx = cur_word_idx.saturating_add(1);
        }
        return Some(Instruction {
            address,
            size: 4,
            mnemonic: "immext".into(),
            operands,
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: pkt_flags,
            sleigh: None,
            structured: None,
        });
    }

    let ext = state.immext.take();
    let mut flow = Flow::Linear;
    let mut target = None;
    let mut data_target = None;
    let mnemonic: String;
    let mut operands = String::new();
    let mut produced_reg: Option<&'static str> = None;

    match iclass {
        0x1 => {
            let op24_27 = (w >> 24) & 0xF;
            let r9 = (((w >> 20) & 0x3) << 7) | ((w >> 1) & 0x7F);
            let tgt = pkt_rel_branch_target(pkt_pc, ext, r9, 9);
            if op24_27 >= 0x6 {
                let r16 = sub_reg_name((w >> 16) & 0xF);
                mnemonic = "tfr_jump".into();
                if op24_27 >= 0x7 {
                    let rd = sub_reg_name((w >> 8) & 0xF);
                    produced_reg = Some(rd);
                    operands = format!("{rd} = {r16}; jump 0x{tgt:x}");
                } else {
                    let u6 = (w >> 8) & 0x3F;
                    produced_reg = Some(r16);
                    operands = format!("{r16} = #0x{u6:x}; jump 0x{tgt:x}");
                }
                flow = Flow::Jump;
                target = Some(tgt);
            } else {
                let rs = sub_reg_name((w >> 16) & 0xF);
                let neg = ((w >> 22) & 1) != 0;
                let sense = if neg { "!p0.new" } else { "p0.new" };
                let (cmp_op, cmp_rhs) = match op24_27 {
                    0 => ("cmp.eq", format!("#0x{:x}", (w >> 8) & 0x1F)),
                    1 => {
                        if ((w >> 23) & 1) == 0 {
                            ("cmp.gtu", format!("#0x{:x}", (w >> 8) & 0x1F))
                        } else {
                            match (w >> 8) & 3 {
                                0 => ("cmp.eq", "#-0x1".to_string()),
                                1 => ("cmp.gt", "#-0x1".to_string()),
                                3 => ("tstbit", "#0x0".to_string()),
                                _ => ("cmp.eq", "#-0x1".to_string()),
                            }
                        }
                    }
                    4 => ("cmp.eq", sub_reg_name((w >> 8) & 0xF).to_string()),
                    5 => ("cmp.gtu", sub_reg_name((w >> 8) & 0xF).to_string()),
                    _ => ("cmp.eq", format!("#0x{:x}", (w >> 8) & 0x1F)),
                };
                mnemonic = "cmp_jump".into();
                operands = format!("p0 = {cmp_op}({rs},{cmp_rhs}); if ({sense}) jump 0x{tgt:x}");
                flow = Flow::Conditional;
                target = Some(tgt);
            }
        }
        0x2 => {
            let op24_27 = (w >> 24) & 0xF;
            let rs_new = resolve_new_reg(state, (w >> 16) & 7);
            let r9 = (((w >> 20) & 0x3) << 7) | ((w >> 1) & 0x7F);
            let tgt = pkt_rel_branch_target(pkt_pc, ext, r9, 9);
            let neg = ((w >> 22) & 1) != 0;
            let sense = if neg { "!" } else { "" };
            mnemonic = "if_cmp_jump".into();
            operands = match op24_27 {
                0x0 => format!(
                    "if ({sense}cmp.eq({rs_new},{})) jump 0x{tgt:x}",
                    reg_name((w >> 8) & 31)
                ),
                0x1 => format!(
                    "if ({sense}cmp.gtu({rs_new},{})) jump 0x{tgt:x}",
                    reg_name((w >> 8) & 31)
                ),
                0x2 => format!(
                    "if ({sense}cmp.gtu({},{rs_new})) jump 0x{tgt:x}",
                    reg_name((w >> 8) & 31)
                ),
                0x4 => format!(
                    "if ({sense}cmp.eq({rs_new},#0x{:x})) jump 0x{tgt:x}",
                    (w >> 8) & 0x1F
                ),
                0x5 => format!(
                    "if ({sense}cmp.gtu({rs_new},#0x{:x})) jump 0x{tgt:x}",
                    (w >> 8) & 0x1F
                ),
                _ => {
                    let s_neg = ((w >> 26) & 1) != 0;
                    let s_sense = if s_neg || neg { "!" } else { "" };
                    format!("if ({s_sense}cmp.eq({rs_new},#0x0)) jump 0x{tgt:x}")
                }
            };
            flow = Flow::Conditional;
            target = Some(tgt);
        }
        0x3 => {
            // Iclass 0x3: store-immediate, indexed load/store, memop (memw += Rt / #u5), GP-rel
            let op24_27 = (w >> 24) & 0xF;
            let rs = reg_name((w >> 16) & 31);
            match op24_27 {
                0x8 | 0x9 | 0xC | 0xD => {
                    // Predicated/unpredicated store-immediate: [if ([!]Pu[.new]),] Rs, #off, #imm
                    let pred = matches!(op24_27, 0x8 | 0x9);
                    let pnew = op24_27 == 0x9;
                    let size_bits = (w >> 21) & 0x3;
                    let (mnem, scale) = match size_bits {
                        0 => ("memb_st_imm", 1i64),
                        1 => ("memh_st_imm", 2i64),
                        _ => ("memw_st_imm", 4i64),
                    };
                    let u6 = ((w >> 7) & 0x3F) as i64;
                    let off = u6 * scale;
                    mnemonic = mnem.into();
                    if pred {
                        let pu = pred_name((w >> 5) & 3);
                        let neg = ((w >> 23) & 1) != 0;
                        let val = if let Some(e) = ext {
                            let raw6 = (((w >> 13) & 1) << 5) | (w & 0x1F);
                            i64::from(((e & !0x3F) | raw6) as i32)
                        } else {
                            sign_extend(w & 0x1F, 5)
                        };
                        let ps = match (neg, pnew) {
                            (false, false) => pu.to_string(),
                            (true, false) => format!("!{pu}"),
                            (false, true) => format!("{pu}.new"),
                            (true, true) => format!("!{pu}.new"),
                        };
                        operands =
                            format!("if ({ps}), {rs}, #0x{off:x}, {}", format_signed_hex(val));
                    } else {
                        let val = if let Some(e) = ext {
                            i64::from(((e & !0x3F) | (w & 0x3F)) as i32)
                        } else {
                            let s8 = (((w >> 13) & 1) << 7) | (w & 0x7F);
                            sign_extend(s8, 8)
                        };
                        operands = format!("{rs}, #0x{off:x}, {}", format_signed_hex(val));
                    }
                }
                0xA => {
                    // Indexed load: Rd = memX(Rs + Rt << #u2)
                    let rd_idx = w & 31;
                    let rt = reg_name((w >> 8) & 31);
                    let u2 = (((w >> 13) & 1) << 1) | ((w >> 7) & 1);
                    let op21_23 = (w >> 21) & 7;
                    let (mnem, is_pair) = match op21_23 {
                        0 => ("memb_ld_idx", false),
                        1 => ("memub_ld_idx", false),
                        2 => ("memh_ld_idx", false),
                        3 => ("memuh_ld_idx", false),
                        4 => ("memw_ld_idx", false),
                        6 => ("memd_ld_idx", true),
                        _ => ("memw_ld_idx", false),
                    };
                    let rd_str = if is_pair {
                        reg_pair_name(rd_idx)
                    } else {
                        let r = reg_name(rd_idx);
                        produced_reg = Some(r);
                        r
                    };
                    mnemonic = mnem.into();
                    operands = format!("{rd_str}, {rs}, {rt}, #0x{u2:x}");
                }
                0xB => {
                    // Indexed store: memX(Rs + Rt << #u2) = Ru
                    let ru = reg_name(w & 31);
                    let rt = reg_name((w >> 8) & 31);
                    let u2 = (((w >> 13) & 1) << 1) | ((w >> 7) & 1);
                    let op21_23 = (w >> 21) & 7;
                    mnemonic = match op21_23 {
                        0 | 1 => "memb_st_idx",
                        2 | 3 => "memh_st_idx",
                        6 => "memd_st_idx",
                        _ => "memw_st_idx",
                    }
                    .into();
                    operands = format!("{rs}, {rt}, #0x{u2:x}, {ru}");
                }
                0xE | 0xF => {
                    // memop: memw/memh/memb(Rs+#u6:scale) += / -= / &= / |= Rt / #u5
                    let op21_23 = (w >> 21) & 7;
                    let u6 = ((w >> 7) & 0x3F) as i64;
                    let scale = match (w >> 21) & 3 {
                        0 => 1,
                        1 => 2,
                        _ => 4,
                    };
                    let is_imm = op24_27 == 0xF;
                    let mop = (w >> 5) & 0x3;
                    let op_sym = match mop {
                        0 => "+=",
                        1 => "-=",
                        2 => "&=",
                        _ => "|=",
                    };
                    let rhs = if is_imm {
                        format!("#0x{:x}", w & 0x1F)
                    } else {
                        reg_name(w & 31).to_string()
                    };
                    let sz = match op21_23 & 3 {
                        0 => "memb_op",
                        1 => "memh_op",
                        _ => "memw_op",
                    };
                    mnemonic = sz.into();
                    operands = format!("{rs}, #0x{:x}, {op_sym}, {rhs}", u6 * scale);
                }
                _ => {
                    mnemonic = "hx_op_3".into();
                    operands = format!("0x{w:08x}");
                }
            }
        }
        0x4 => {
            // Iclass 0x4: Predicated loads and stores: `if ([!]Pu[.new]) ...`
            let op24_27 = (w >> 24) & 0xF;
            let op21_23 = (w >> 21) & 7;
            let rs = reg_name((w >> 16) & 31);
            let pu = pred_name((w >> 11) & 3);
            let neg = match op24_27 {
                0x1 | 0x3 | 0x5 | 0x7 | 0x9 | 0xB | 0xD | 0xF => ((w >> 24) & 1) != 0,
                _ => false,
            };
            let pnew = matches!(op24_27, 0x2 | 0x3 | 0x6 | 0x7 | 0xA | 0xB | 0xE | 0xF);
            // Notice in 41dd4010: op24_27=1 -> (w>>24)&1==1, bit12=0! Wait in 41dd4010 (`if (p0) r17:16 = memd(r29+#0x0)`),
            // (0x41dd4010 >> 24) & 0xF == 1, bit[13] == 0, bit[12] == 0, bits[10:9] == 0!
            // In 43dd4010 (`if (p0.new) r17:16 = memd(r29+#0x0)`), bit[25] == 1 (`op24_27 = 3`)!
            let _ = neg;
            let is_neg = ((w >> 12) & 1) != 0 && op24_27 < 0x8;
            let ps = match (is_neg, pnew) {
                (false, false) => pu.to_string(),
                (true, false) => format!("!{pu}"),
                (false, true) => format!("{pu}.new"),
                (true, true) => format!("!{pu}.new"),
            };
            let is_store = (w & 0x0800_0000) != 0;
            if !is_store {
                let rd_idx = w & 31;
                let u6 = (w >> 5) & 0x3F;
                let (mnem, scale, is_pair) = match op21_23 {
                    0 => ("memb_ld", 1i64, false),
                    1 => ("memub_ld", 1i64, false),
                    2 => ("memh_ld", 2i64, false),
                    3 => ("memuh_ld", 2i64, false),
                    4 => ("memw_ld", 4i64, false),
                    6 => ("memd_ld", 8i64, true),
                    _ => ("memw_ld", 4i64, false),
                };
                let off =
                    i64::from(apply_immext_u32(ext, u6)) * if ext.is_some() { 1 } else { scale };
                let rd_str = if is_pair {
                    reg_pair_name(rd_idx)
                } else {
                    let r = reg_name(rd_idx);
                    produced_reg = Some(r);
                    r
                };
                mnemonic = format!("if_{mnem}");
                operands = format!("{ps}, {rd_str}, {rs}, {}", format_signed_hex(off));
            } else {
                let rt_idx = (w >> 8) & 31;
                let u6 = w & 0x3F;
                let (mnem, scale, is_pair) = match op21_23 {
                    0 | 1 => ("memb_st", 1i64, false),
                    2 | 3 => ("memh_st", 2i64, false),
                    4 => ("memw_st", 4i64, false),
                    6 => ("memd_st", 8i64, true),
                    _ => ("memw_st", 4i64, false),
                };
                let off =
                    i64::from(apply_immext_u32(ext, u6)) * if ext.is_some() { 1 } else { scale };
                let rt_str = if is_pair {
                    reg_pair_name(rt_idx)
                } else {
                    reg_name(rt_idx)
                };
                mnemonic = format!("if_{mnem}");
                operands = format!("{ps}, {rs}, {}, {rt_str}", format_signed_hex(off));
            }
        }
        0x5 => {
            let op24_27 = (w >> 24) & 0xF;
            match op24_27 {
                0x8 | 0x9 => {
                    let r22 =
                        (((w >> 16) & 0x1FF) << 13) | (((w >> 13) & 1) << 12) | ((w >> 1) & 0xFFF);
                    let tgt = pkt_rel_branch_target(pkt_pc, ext, r22, 22);
                    mnemonic = "jump".into();
                    operands = format!("0x{tgt:x}");
                    flow = Flow::Jump;
                    target = Some(tgt);
                }
                0xA | 0xB => {
                    let r22 =
                        (((w >> 16) & 0x1FF) << 13) | (((w >> 13) & 1) << 12) | ((w >> 1) & 0xFFF);
                    let tgt = pkt_rel_branch_target(pkt_pc, ext, r22, 22);
                    mnemonic = "call".into();
                    operands = format!("0x{tgt:x}");
                    flow = Flow::Call;
                    target = Some(tgt);
                }
                0xC => {
                    let r15 = (((w >> 22) & 0x3) << 13)
                        | (((w >> 16) & 0x1F) << 8)
                        | (((w >> 13) & 1) << 7)
                        | ((w >> 1) & 0x7F);
                    let tgt = pkt_rel_branch_target(pkt_pc, ext, r15, 15);
                    let p = pred_name((w >> 8) & 3);
                    let neg = ((w >> 21) & 1) != 0;
                    let pnew = ((w >> 11) & 1) != 0;
                    let ps = if pnew {
                        format!("{p}.new")
                    } else {
                        p.to_string()
                    };
                    mnemonic = if neg { "if_not_jump" } else { "if_jump" }.into();
                    operands = format!("{ps}, 0x{tgt:x}");
                    flow = Flow::Conditional;
                    target = Some(tgt);
                }
                0xD => {
                    let r15 = (((w >> 22) & 0x3) << 13)
                        | (((w >> 16) & 0x1F) << 8)
                        | (((w >> 13) & 1) << 7)
                        | ((w >> 1) & 0x7F);
                    let tgt = pkt_rel_branch_target(pkt_pc, ext, r15, 15);
                    let p = pred_name((w >> 8) & 3);
                    let neg = ((w >> 21) & 1) != 0;
                    mnemonic = if neg { "if_not_call" } else { "if_call" }.into();
                    operands = format!("{p}, 0x{tgt:x}");
                    flow = Flow::Call;
                    target = Some(tgt);
                }
                0x2 => {
                    let rs_idx = (w >> 16) & 31;
                    let rs = reg_name(rs_idx);
                    mnemonic = "jumpr".into();
                    operands = rs.into();
                    flow = if rs_idx == 31 {
                        Flow::Return
                    } else {
                        Flow::Jump
                    };
                }
                0x0 => {
                    let rs = reg_name((w >> 16) & 31);
                    mnemonic = "callr".into();
                    operands = rs.into();
                    flow = Flow::Call;
                }
                0x3 => {
                    let rs = reg_name((w >> 16) & 31);
                    let pu = pred_name((w >> 8) & 3);
                    let neg = ((w >> 21) & 1) != 0;
                    let pnew = ((w >> 11) & 1) != 0;
                    let ps = if pnew {
                        format!("{pu}.new")
                    } else {
                        pu.to_string()
                    };
                    mnemonic = if neg { "if_not_jumpr" } else { "if_jumpr" }.into();
                    operands = format!("{ps}, {rs}");
                    flow = Flow::Conditional;
                }
                0x1 => {
                    let rs = reg_name((w >> 16) & 31);
                    let pu = pred_name((w >> 8) & 3);
                    let neg = ((w >> 21) & 1) != 0;
                    mnemonic = if neg { "if_not_callr" } else { "if_callr" }.into();
                    operands = format!("{pu}, {rs}");
                    flow = Flow::Call;
                }
                _ => {
                    mnemonic = "br_misc".into();
                    operands = format!("0x{w:08x}");
                }
            }
        }
        0x6 => {
            let op24_27 = (w >> 24) & 0xF;
            if matches!(op24_27, 0x0 | 0x1 | 0x9) {
                let r7 = (((w >> 8) & 0x1F) << 2) | ((w >> 3) & 0x3);
                let loop_start = pkt_rel_branch_target(pkt_pc, ext, r7, 7);
                let is_loop1 = ((w >> 21) & 1) != 0 || op24_27 == 0x1;
                mnemonic = if is_loop1 { "loop1" } else { "loop0" }.into();
                if op24_27 == 0x9 {
                    let u10 = (((w >> 16) & 0x1F) << 5) | (((w >> 5) & 0x7) << 2) | (w & 0x3);
                    operands = format!("0x{loop_start:x}, #0x{u10:x}");
                } else {
                    let rs = reg_name((w >> 16) & 31);
                    operands = format!("0x{loop_start:x}, {rs}");
                }
                data_target = Some(loop_start);
            } else if op24_27 == 0xA && ((w >> 20) & 0xF) == 0x4 {
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let u6 = (w >> 7) & 0x3F;
                let imm = apply_immext_signed(ext, u6, 6);
                let tgt = pkt_pc.wrapping_add_signed(imm) & 0xFFFF_FFFF;
                mnemonic = "add_pc".into();
                operands = format!("{rd}, pc, {}", format_signed_hex(imm));
                data_target = Some(tgt);
            } else if op24_27 == 0xB {
                // Predicate logic: C2_and / C2_or / C2_xor / C2_not / C2_andn / C2_orn / C2_all8 / C2_any8
                let pd = pred_name(w & 3);
                let ps = pred_name((w >> 16) & 3);
                let pt = pred_name((w >> 8) & 3);
                let op21_23 = (w >> 21) & 7;
                mnemonic = match op21_23 {
                    0 => "pred_and",
                    1 => "pred_or",
                    2 => "pred_xor",
                    3 => "pred_andn",
                    6 => "pred_not",
                    7 => "pred_orn",
                    _ => "pred_op",
                }
                .into();
                if op21_23 == 6 {
                    operands = format!("{pd}, {ps}");
                } else {
                    operands = format!("{pd}, {ps}, {pt}");
                }
            } else if op24_27 == 0x2 && ((w >> 21) & 7) == 0 {
                let cx = ctrl_reg_name(w & 31);
                let rs = reg_name((w >> 16) & 31);
                mnemonic = "tfr_cr_w".into();
                operands = format!("{cx}, {rs}");
            } else if op24_27 == 0xA && ((w >> 21) & 7) == 0 {
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let cx = ctrl_reg_name((w >> 16) & 31);
                mnemonic = "tfr_cr_r".into();
                operands = format!("{rd}, {cx}");
            } else {
                mnemonic = "cr_op".into();
                operands = format!("0x{w:08x}");
            }
        }
        0x7 => {
            if (w & 0xFF00_0000) == 0x7F00_0000 {
                mnemonic = "nop".into();
            } else if (w >> 24) == 0x78 {
                // A2_tfrsi: Rd = #s16 (s16 encoded across bits [23:22], [20:16], [13:5]; bit 21 is 0)
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let raw16 =
                    (((w >> 22) & 0x3) << 14) | (((w >> 16) & 0x1F) << 9) | ((w >> 5) & 0x1FF);
                let val = apply_immext_signed(ext, raw16, 16);
                mnemonic = "imm_mov".into();
                operands = format!("{rd}, {}", format_signed_hex(val));
            } else if (w >> 24) == 0x7E {
                // Predicated imm_mov: if ([!]Pu[.new]) Rd = #s12 / ##u32
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let pu = pred_name((w >> 21) & 3);
                let neg = ((w >> 23) & 1) != 0;
                let pnew = ((w >> 20) & 1) != 0;
                let ps = match (neg, pnew) {
                    (false, false) => pu.to_string(),
                    (true, false) => format!("!{pu}"),
                    (false, true) => format!("{pu}.new"),
                    (true, true) => format!("!{pu}.new"),
                };
                let raw12 = (((w >> 16) & 0xF) << 8) | ((w >> 5) & 0xFF);
                let val = apply_immext_signed(ext, raw12, 12);
                mnemonic = "if_imm_mov".into();
                operands = format!("{ps}, {rd}, {}", format_signed_hex(val));
            } else if (w >> 24) == 0x71 || (w >> 24) == 0x72 {
                // A2_tfril / A2_tfrih: Rx.L = #u16 / Rx.H = #u16
                let rx = reg_name(w & 31);
                produced_reg = Some(rx);
                let u16_val = (((w >> 16) & 0x7F) << 9) | ((w >> 5) & 0x1FF);
                mnemonic = if (w >> 24) == 0x71 { "tfril" } else { "tfrih" }.into();
                operands = format!("{rx}, #0x{u16_val:x}");
            } else if (w >> 24) == 0x70 {
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let rs = reg_name((w >> 16) & 31);
                let op20_23 = (w >> 20) & 0xF;
                mnemonic = match op20_23 {
                    0x0 => "aslh",
                    0x2 => "asrh",
                    0x6 => "tfr",
                    0xA => "sxtb",
                    0xC => "zxth",
                    0xE => "sxth",
                    _ => "tfr",
                }
                .into();
                operands = format!("{rd}, {rs}");
            } else if (w >> 24) == 0x73 {
                if ((w >> 13) & 1) == 0 {
                    // C2_muxri / C2_muxir: Rd = mux(Pu, Rs/#s8, #s8/Rs)
                    let rd = reg_name(w & 31);
                    produced_reg = Some(rd);
                    let pu = pred_name((w >> 21) & 3);
                    let rs = reg_name((w >> 16) & 31);
                    let s8 = apply_immext_signed(ext, (w >> 5) & 0xFF, 8);
                    mnemonic = "mux".into();
                    if ((w >> 23) & 1) != 0 {
                        operands = format!("{rd}, {pu}, {}, {rs}", format_signed_hex(s8));
                    } else {
                        operands = format!("{rd}, {pu}, {rs}, {}", format_signed_hex(s8));
                    }
                } else {
                    // A4_combineri / A4_combineir: Rdd = combine(#s8/Rs, Rs/#s8)
                    let rdd = reg_pair_name(w & 31);
                    let rs = reg_name((w >> 16) & 31);
                    let s8 = apply_immext_signed(ext, (w >> 5) & 0xFF, 8);
                    let is_ir = ((w >> 23) & 1) == 0;
                    mnemonic = "combine".into();
                    if is_ir {
                        operands = format!("{rdd}, {}, {rs}", format_signed_hex(s8));
                    } else {
                        operands = format!("{rdd}, {rs}, {}", format_signed_hex(s8));
                    }
                }
            } else if (w >> 24) == 0x74 {
                // Predicated add(Rs, #s8/##u32): if ([!]Pu[.new]) Rd = add(Rs, #s8)
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let rs = reg_name((w >> 16) & 31);
                let pu = pred_name((w >> 21) & 3);
                let neg = ((w >> 23) & 1) != 0;
                let pnew = ((w >> 13) & 1) != 0;
                let ps = match (neg, pnew) {
                    (false, false) => pu.to_string(),
                    (true, false) => format!("!{pu}"),
                    (false, true) => format!("{pu}.new"),
                    (true, true) => format!("!{pu}.new"),
                };
                let s8 = (w >> 5) & 0xFF;
                let val = apply_immext_signed(ext, s8, 8);
                mnemonic = "if_add".into();
                operands = format!("{ps}, {rd}, {rs}, {}", format_signed_hex(val));
            } else if (w >> 24) == 0x75 {
                let pd = pred_name(w & 3);
                let rs = reg_name((w >> 16) & 31);
                let op22_23 = (w >> 22) & 3;
                let neg = ((w >> 4) & 1) != 0;
                let s10 = (((w >> 21) & 1) << 9) | ((w >> 5) & 0x1FF);
                let u9 = (w >> 5) & 0x1FF;
                let val = if op22_23 == 2 {
                    i64::from(apply_immext_u32(ext, u9))
                } else {
                    apply_immext_signed(ext, s10, 10)
                };
                mnemonic = match (op22_23, neg) {
                    (0, false) => "cmp.eq",
                    (0, true) => "cmp.ne",
                    (1, false) => "cmp.gt",
                    (1, true) => "cmp.le",
                    (2, false) => "cmp.gtu",
                    (2, true) => "cmp.leu",
                    _ => "cmp.eq",
                }
                .into();
                operands = format!("{pd}, {rs}, {}", format_signed_hex(val));
            } else if (w >> 24) == 0x76 {
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let rs = reg_name((w >> 16) & 31);
                let s10 = (((w >> 21) & 1) << 9) | ((w >> 5) & 0x1FF);
                let val = apply_immext_signed(ext, s10, 10);
                let op22_23 = (w >> 22) & 3;
                mnemonic = match op22_23 {
                    0 => "and",
                    1 => "sub_imm_lhs", // Rd = sub(#s10, Rs)
                    2 => "or",
                    _ => "and",
                }
                .into();
                if op22_23 == 1 {
                    operands = format!("{rd}, {}, {rs}", format_signed_hex(val));
                } else {
                    operands = format!("{rd}, {rs}, {}", format_signed_hex(val));
                }
            } else if matches!((w >> 24) & 0xFF, 0x7A | 0x7B) {
                // C2_muxii: Rd = mux(Pu, #s8_t, #s8_f)
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let pu = pred_name((w >> 23) & 3);
                let s8_t = apply_immext_signed(ext, (w >> 5) & 0xFF, 8);
                let s8_f = sign_extend((((w >> 16) & 0x7F) << 1) | ((w >> 13) & 1), 8);
                mnemonic = "mux".into();
                operands = format!(
                    "{rd}, {pu}, {}, {}",
                    format_signed_hex(s8_t),
                    format_signed_hex(s8_f)
                );
            } else if (w >> 24) == 0x7C {
                // A2_combineii / A4_combineii: Rdd = combine(#hi, #lo)
                let rdd = reg_pair_name(w & 31);
                let raw_hi = (w >> 5) & 0xFF;
                let (hi, lo) = if (w & 0x0080_0000) != 0 {
                    let hi = sign_extend(raw_hi, 8);
                    let raw_lo = (((w >> 16) & 0x1F) << 1) | ((w >> 13) & 1);
                    let lo = apply_immext_u32(ext, raw_lo) as i64;
                    (hi, lo)
                } else {
                    let hi = apply_immext_signed(ext, raw_hi, 8);
                    let raw_lo = (((w >> 16) & 0x7F) << 1) | ((w >> 13) & 1);
                    let lo = sign_extend(raw_lo, 8);
                    (hi, lo)
                };
                mnemonic = "combine".into();
                operands = format!(
                    "{rdd}, {}, {}",
                    format_signed_hex(hi),
                    format_signed_hex(lo)
                );
            } else {
                let rd = reg_name(w & 31);
                produced_reg = Some(rd);
                let rs = reg_name((w >> 16) & 31);
                mnemonic = "alu_imm".into();
                operands = format!("{rd}, {rs}, 0x{w:08x}");
            }
        }
        0x8 => {
            let rd_idx = w & 31;
            let rs_idx = (w >> 16) & 31;
            let rd = reg_name(rd_idx);
            let rs = reg_name(rs_idx);
            let top8 = (w >> 24) & 0xFF;
            let op21_23 = (w >> 21) & 7;
            let u5 = (w >> 8) & 0x1F;
            let u6 = (w >> 8) & 0x3F;
            match top8 {
                0x80 => {
                    // S2_asr_i_p / lsr_i_p / asl_i_p: Rdd = op(Rss, #u6)
                    let rdd = reg_pair_name(rd_idx);
                    let rss = reg_pair_name(rs_idx);
                    mnemonic = match (w >> 5) & 7 {
                        0 => "asr_p",
                        1 => "lsr_p",
                        2 => "asl_p",
                        _ => "shift_p",
                    }
                    .into();
                    operands = format!("{rdd}, {rss}, #0x{u6:x}");
                }
                0x85 => {
                    // S2_tstbit_i / S2_bitsclr_i
                    let pd = pred_name(w & 3);
                    let op_pred = (w >> 21) & 7;
                    let (mnem, imm) = match op_pred {
                        0 => ("tstbit", u5),
                        1 => ("not_tstbit", u5),
                        4 => ("bitsclr", u6),
                        5 => ("not_bitsclr", u6),
                        _ => ("tstbit", u5),
                    };
                    mnemonic = mnem.into();
                    operands = format!("{pd}, {rs}, #0x{imm:x}");
                }
                0x88 => {
                    // S2_bitsplit_i: Rdd = bitsplit(Rs, #u5)
                    let rdd = reg_pair_name(rd_idx);
                    mnemonic = "bitsplit".into();
                    operands = format!("{rdd}, {rs}, #0x{u5:x}");
                }
                0x8C => {
                    produced_reg = Some(rd);
                    let sub_op = (w >> 5) & 7;
                    if op21_23 == 4 && sub_op == 7 {
                        mnemonic = "swiz".into();
                        operands = format!("{rd}, {rs}");
                    } else if op21_23 == 0 && sub_op == 3 {
                        mnemonic = "rol".into();
                        operands = format!("{rd}, {rs}, #0x{u5:x}");
                    } else if op21_23 == 6 {
                        mnemonic = match sub_op {
                            0 => "setbit",
                            1 => "clrbit",
                            2 => "togglebit",
                            _ => "setbit",
                        }
                        .into();
                        operands = format!("{rd}, {rs}, #0x{u5:x}");
                    } else if op21_23 == 0 {
                        mnemonic = match sub_op {
                            0 => "asr",
                            1 => "lsr",
                            2 => "asl",
                            3 => "rol",
                            _ => "shift",
                        }
                        .into();
                        operands = format!("{rd}, {rs}, #0x{u5:x}");
                    } else {
                        mnemonic = match op21_23 {
                            1 => "asr",
                            2 => "asl",
                            _ => "shift",
                        }
                        .into();
                        operands = format!("{rd}, {rs}, #0x{u5:x}");
                    }
                }
                0x8D => {
                    // S2_extractu / S2_extract: Rd = extractu(Rs, #width, #offset)
                    produced_reg = Some(rd);
                    let width = (w >> 8) & 0x1F;
                    let offset = (w >> 5) & 0x7 | (((w >> 21) & 0x3) << 3);
                    mnemonic = if ((w >> 23) & 1) != 0 {
                        "extract"
                    } else {
                        "extractu"
                    }
                    .into();
                    operands = format!("{rd}, {rs}, #0x{width:x}, #0x{offset:x}");
                }
                0x8E => {
                    // Shift-accumulate: Rd [+=|-=|&=|^=| |=] lsr/asl/asr(Rs, #u5)
                    produced_reg = Some(rd);
                    let is_plus_or_or = ((w >> 7) & 1) != 0;
                    let acc_op = match (op21_23, is_plus_or_or) {
                        (0 | 1, false) => "sh_sub",
                        (0 | 1, true) => "sh_add",
                        (2 | 3, false) => "sh_and",
                        (2 | 3, true) => "sh_or",
                        (4 | 5, _) => "sh_xor",
                        _ => "sh_and",
                    };
                    let dir = match (w >> 5) & 3 {
                        0 => "asr",
                        1 => "lsr",
                        2 => "asl",
                        3 => "rol",
                        _ => "lsr",
                    };
                    mnemonic = acc_op.into();
                    operands = format!("{rd}, {dir}, {rs}, #0x{u5:x}");
                }
                0x8F => {
                    // S2_insert: Rx = insert(Rs, #width, #offset)
                    produced_reg = Some(rd);
                    let width = (w >> 8) & 0x1F;
                    let offset = (w >> 5) & 0x7 | (((w >> 21) & 0x3) << 3);
                    mnemonic = "insert".into();
                    operands = format!("{rd}, {rs}, #0x{width:x}, #0x{offset:x}");
                }
                _ => {
                    produced_reg = Some(rd);
                    mnemonic = "shift".into();
                    operands = format!("{rd}, {rs}, #0x{u5:x}");
                }
            }
        }
        0x9 => {
            let top8 = (w >> 24) & 0xFF;
            let top16 = (w >> 16) & 0xFFFF;
            if (w & 0xFFFF_1F1F) == 0x961E_001E {
                mnemonic = "dealloc_return".into();
                flow = Flow::Return;
            } else if top16 == 0x961E
                || (w >> 20) == 0x961
                || (w >> 20) == 0x963
                || (w >> 20) == 0x965
            {
                let pu = pred_name((w >> 8) & 3);
                let pnew = ((w >> 11) & 1) != 0;
                let neg = ((w >> 13) & 1) != 0;
                let ps = match (neg, pnew) {
                    (false, false) => pu.to_string(),
                    (true, false) => format!("!{pu}"),
                    (false, true) => format!("{pu}.new"),
                    (true, true) => format!("!{pu}.new"),
                };
                mnemonic = "if_dealloc_return".into();
                operands = ps;
                flow = Flow::Conditional;
            } else if top16 == 0x901E && (w & 31) == 30 {
                mnemonic = "deallocframe".into();
            } else if (top8 & 0xF8) == 0x98 {
                // Post-increment load: Rd = memX(Rx++#s4:scale) (0x9B / 0x99)
                let op21_23 = (w >> 21) & 7;
                let rx = reg_name((w >> 16) & 31);
                let rd_idx = w & 31;
                let s4 = sign_extend((w >> 5) & 0xF, 4);
                let (size_mnem, scale, is_pair) = match op21_23 {
                    0 => ("memb_ld_pi", 1i64, false),
                    1 => ("memub_ld_pi", 1i64, false),
                    2 => ("memh_ld_pi", 2i64, false),
                    3 => ("memuh_ld_pi", 2i64, false),
                    4 => ("memw_ld_pi", 4i64, false),
                    6 => ("memd_ld_pi", 8i64, true),
                    _ => ("memw_ld_pi", 4i64, false),
                };
                let rd_str = if is_pair {
                    reg_pair_name(rd_idx)
                } else {
                    let r = reg_name(rd_idx);
                    produced_reg = Some(r);
                    r
                };
                mnemonic = size_mnem.into();
                operands = format!("{rd_str}, {rx}, {}", format_signed_hex(s4 * scale));
            } else {
                // L2_loadri_io / L2_loadrd_io etc. (0x90..=0x97): 11-bit signed scaled offset
                let op21_23 = (w >> 21) & 7;
                let rs = reg_name((w >> 16) & 31);
                let rd_idx = w & 31;
                let (size_mnem, scale, is_pair) = match op21_23 {
                    0 => ("memb_ld", 1i64, false),
                    1 => ("memub_ld", 1i64, false),
                    2 => ("memh_ld", 2i64, false),
                    3 => ("memuh_ld", 2i64, false),
                    4 => ("memw_ld", 4i64, false),
                    6 => ("memd_ld", 8i64, true),
                    _ => ("memw_ld", 4i64, false),
                };
                let s11 = (((w >> 25) & 0x3) << 9) | ((w >> 5) & 0x1FF);
                let off = if let Some(e) = ext {
                    i64::from(((e & !0x3F) | (s11 & 0x3F)) as i32)
                } else {
                    sign_extend(s11, 11) * scale
                };
                let rd_str = if is_pair {
                    reg_pair_name(rd_idx)
                } else {
                    let r = reg_name(rd_idx);
                    produced_reg = Some(r);
                    r
                };
                mnemonic = size_mnem.into();
                operands = format!("{rd_str}, {rs}, {}", format_signed_hex(off));
            }
        }
        0xA => {
            let top8 = (w >> 24) & 0xFF;
            if (w >> 16) == 0xA09D {
                let u11 = w & 0x7FF;
                mnemonic = "allocframe".into();
                operands = format!("#0x{:x}", u11 * 8);
            } else if (top8 & 0xF8) == 0xA8 {
                // Post-increment store: memX(Rx++#s4:scale) = Rt / Nt.new
                let op21_23 = (w >> 21) & 7;
                let rx = reg_name((w >> 16) & 31);
                let s4 = sign_extend((w >> 3) & 0xF, 4);
                let is_new = op21_23 == 5;
                if is_new {
                    let sz_sel = (w >> 11) & 0x3;
                    let (size_mnem, scale) = match sz_sel {
                        0 => ("memb_st_pi", 1i64),
                        1 => ("memh_st_pi", 2i64),
                        _ => ("memw_st_pi", 4i64),
                    };
                    let nt = resolve_new_reg(state, (w >> 8) & 7);
                    mnemonic = size_mnem.into();
                    operands = format!("{rx}, {}, {nt}", format_signed_hex(s4 * scale));
                } else {
                    let rt_idx = (w >> 8) & 31;
                    let (size_mnem, scale, is_pair) = match op21_23 {
                        0 | 1 => ("memb_st_pi", 1i64, false),
                        2 | 3 => ("memh_st_pi", 2i64, false),
                        6 => ("memd_st_pi", 8i64, true),
                        _ => ("memw_st_pi", 4i64, false),
                    };
                    let rt_str = if is_pair {
                        reg_pair_name(rt_idx)
                    } else {
                        reg_name(rt_idx)
                    };
                    mnemonic = size_mnem.into();
                    operands = format!("{rx}, {}, {rt_str}", format_signed_hex(s4 * scale));
                }
            } else {
                // S2_storeri_io / S2_storernew_io (0xA0..=0xA7): 11-bit signed scaled offset
                let op21_23 = (w >> 21) & 7;
                let rs = reg_name((w >> 16) & 31);
                let s11 = (((w >> 25) & 0x3) << 9) | (((w >> 13) & 0x1) << 8) | (w & 0xFF);
                if op21_23 == 5 {
                    let sz_sel = (w >> 11) & 0x3;
                    let (size_mnem, scale) = match sz_sel {
                        0 => ("memb_st", 1i64),
                        1 => ("memh_st", 2i64),
                        _ => ("memw_st", 4i64),
                    };
                    let off = if let Some(e) = ext {
                        i64::from(((e & !0x3F) | (s11 & 0x3F)) as i32)
                    } else {
                        sign_extend(s11, 11) * scale
                    };
                    let nt = resolve_new_reg(state, (w >> 8) & 7);
                    mnemonic = size_mnem.into();
                    operands = format!("{rs}, {}, {nt}", format_signed_hex(off));
                } else {
                    let rt_idx = (w >> 8) & 31;
                    let (size_mnem, scale, is_pair) = match op21_23 {
                        0 | 1 => ("memb_st", 1i64, false),
                        2 | 3 => ("memh_st", 2i64, false),
                        4 => ("memw_st", 4i64, false),
                        6 => ("memd_st", 8i64, true),
                        _ => ("memw_st", 4i64, false),
                    };
                    let off = if let Some(e) = ext {
                        i64::from(((e & !0x3F) | (s11 & 0x3F)) as i32)
                    } else {
                        sign_extend(s11, 11) * scale
                    };
                    let rt_str = if is_pair {
                        reg_pair_name(rt_idx)
                    } else {
                        reg_name(rt_idx)
                    };
                    mnemonic = size_mnem.into();
                    operands = format!("{rs}, {}, {rt_str}", format_signed_hex(off));
                }
            }
        }
        0xB => {
            // A2_addi: Rd = add(Rs, #s16)
            let rd = reg_name(w & 31);
            produced_reg = Some(rd);
            let rs = reg_name((w >> 16) & 31);
            let raw16 = (((w >> 21) & 0x7F) << 9) | ((w >> 5) & 0x1FF);
            let val = apply_immext_signed(ext, raw16, 16);
            mnemonic = "add".into();
            operands = format!("{rd}, {rs}, {}", format_signed_hex(val));
        }
        0xC..=0xF => {
            let top8 = (w >> 24) & 0xFF;
            let op21_23 = (w >> 21) & 7;
            let rd_idx = w & 31;
            let rs_idx = (w >> 16) & 31;
            let rt_idx = (w >> 8) & 31;
            let rd = reg_name(rd_idx);
            let rs = reg_name(rs_idx);
            let rt = reg_name(rt_idx);
            match top8 {
                0xC6 => {
                    // Register-count shifts: asr/lsr/asl(Rs, Rt)
                    produced_reg = Some(rd);
                    let sop = (w >> 5) & 3;
                    mnemonic = match sop {
                        0 => "asr",
                        1 => "lsr",
                        2 => "asl",
                        _ => "asr",
                    }
                    .into();
                    operands = format!("{rd}, {rs}, {rt}");
                }
                0xC7 => {
                    // Pd = tstbit/bitsset/bitsclr(Rs, Rt)
                    let pd = pred_name(w & 3);
                    mnemonic = match op21_23 {
                        2 => "bitsset",
                        4 => "bitsclr",
                        _ => "tstbit",
                    }
                    .into();
                    operands = format!("{pd}, {rs}, {rt}");
                }
                0xD2 => {
                    // Pair compares: Pd = cmp.eq/gt/gtu(Rss, Rtt)
                    let pd = pred_name(w & 3);
                    let rss = reg_pair_name(rs_idx);
                    let rtt = reg_pair_name(rt_idx);
                    mnemonic = match op21_23 {
                        0 => "cmp.eq_p",
                        2 => "cmp.gt_p",
                        4 => "cmp.gtu_p",
                        _ => "cmp.eq_p",
                    }
                    .into();
                    operands = format!("{pd}, {rss}, {rtt}");
                }
                0xD3 => {
                    // Pair ALU: Rdd = add/sub/and/or/xor(Rss, Rtt)
                    let rdd = reg_pair_name(rd_idx);
                    let rss = reg_pair_name(rs_idx);
                    let rtt = reg_pair_name(rt_idx);
                    mnemonic = match op21_23 {
                        0 => "add_p",
                        1 => "sub_p",
                        4 => "and_p",
                        5 => "or_p",
                        7 => "xor_p",
                        _ => "add_p",
                    }
                    .into();
                    operands = if op21_23 == 1 {
                        format!("{rdd}, {rtt}, {rss}")
                    } else {
                        format!("{rdd}, {rss}, {rtt}")
                    };
                }
                0xD5 => {
                    produced_reg = Some(rd);
                    if op21_23 == 2 {
                        // A2_addh_l16_hl / ll: Rd = add(Rs.l, Rt.l):<<16
                        mnemonic = "add_hl16".into();
                        operands = format!("{rd}, {rs}, {rt}");
                    } else if op21_23 == 5 {
                        mnemonic = "minu".into();
                        operands = format!("{rd}, {rt}, {rs}");
                    } else if op21_23 == 4 {
                        mnemonic = "min".into();
                        operands = format!("{rd}, {rt}, {rs}");
                    } else if op21_23 == 6 {
                        mnemonic = "max".into();
                        operands = format!("{rd}, {rt}, {rs}");
                    } else if op21_23 == 7 {
                        mnemonic = "maxu".into();
                        operands = format!("{rd}, {rt}, {rs}");
                    } else {
                        mnemonic = "alu32".into();
                        operands = format!("{rd}, {rs}, {rt}");
                    }
                }
                0xDB => {
                    // S4_addaddi / S4_subaddi: Rd = add(Rs, add(Ru, #s6/##u32))
                    let r_dst = reg_name((w >> 8) & 31);
                    let r_src = reg_name((w >> 16) & 31);
                    let r_base = reg_name(w & 31);
                    let raw6 = (((w >> 13) & 1) << 5) | (((w >> 21) & 3) << 3) | ((w >> 5) & 7);
                    let imm = apply_immext_signed(ext, raw6, 6);
                    produced_reg = Some(r_dst);
                    mnemonic = "addaddi".into();
                    operands = format!("{r_dst}, {r_src}, {r_base}, {}", format_signed_hex(imm));
                }
                0xDE => {
                    // S4_op_asl/lsr_ri: Rx = add/sub/and/or(#u8/##u32, asl/lsr(Rx, #u5))
                    let rx = reg_name((w >> 16) & 31);
                    produced_reg = Some(rx);
                    let u5 = (w >> 8) & 0x1F;
                    let u8_raw = (((w >> 23) & 1) << 7)
                        | (((w >> 22) & 1) << 6)
                        | (((w >> 21) & 1) << 5)
                        | (((w >> 13) & 1) << 4)
                        | (((w >> 5) & 7) << 1)
                        | ((w >> 3) & 1);
                    let u8_val = apply_immext_signed(ext, u8_raw, 8);
                    let is_lsr = ((w >> 4) & 1) != 0;
                    let op2 = (w >> 1) & 3;
                    mnemonic = match (op2, is_lsr) {
                        (0, false) => "andi_asl",
                        (0, true) => "andi_lsr",
                        (1, false) => "ori_asl",
                        (1, true) => "ori_lsr",
                        (2, false) => "addi_asl",
                        (2, true) => "addi_lsr",
                        (3, false) => "subi_asl",
                        _ => "subi_lsr",
                    }
                    .into();
                    operands = format!("{rx}, {}, #0x{u5:x}", format_signed_hex(u8_val));
                }
                0xE1 => {
                    // M2_mpysmi / M2_maci / M2_nacci: Rx += / -= mpyi(Rs, #s8/##u32)
                    produced_reg = Some(rd);
                    let s8 = apply_immext_signed(ext, (w >> 5) & 0xFF, 8);
                    mnemonic = if op21_23 >= 4 {
                        "mpyi_sub_imm"
                    } else {
                        "mpyi_add_imm"
                    }
                    .into();
                    operands = format!("{rd}, {rs}, {}", format_signed_hex(s8));
                }
                0xE5 => {
                    // M2_dpmpyuu_s0: Rdd = mpyu(Rs, Rt)
                    let rdd = reg_pair_name(rd_idx);
                    mnemonic = "mpyu_p".into();
                    operands = format!("{rdd}, {rs}, {rt}");
                }
                0xED => {
                    produced_reg = Some(rd);
                    mnemonic = if op21_23 == 2 { "mpyu" } else { "mpyi" }.into();
                    operands = format!("{rd}, {rs}, {rt}");
                }
                0xEF => {
                    // Compound 3-op: Rx += add(Rs, Rt), Rx &= or(Rs, Rt), Rx ^= xor/and(Rs, Rt), Rx +=/-= mpyi(Rs, Rt)
                    produced_reg = Some(rd);
                    let sub_op = (w >> 5) & 0x7;
                    mnemonic = match (op21_23, sub_op) {
                        (0, _) => "add_acc",
                        (2, 0) => "and_and_acc",
                        (2, 1) => "and_or_acc",
                        (2, _) => "or_and_acc",
                        (4, 1) => "sub_add_acc",
                        (4, _) => "xor_acc",
                        (6, 0) => "or_or_acc",
                        (6, 2) => "xor_and_acc",
                        (6, _) => "xor_or_acc",
                        _ => "add_acc",
                    }
                    .into();
                    operands = format!("{rd}, {rs}, {rt}");
                }
                0xF1 => {
                    produced_reg = Some(rd);
                    mnemonic = match op21_23 {
                        0 => "and",
                        1 => "or",
                        3 => "xor",
                        4 => "andn",
                        5 => "orn",
                        _ => "alu32",
                    }
                    .into();
                    operands = format!("{rd}, {rs}, {rt}");
                }
                0xF2 => {
                    let pd = pred_name(w & 3);
                    let neg = ((w >> 4) & 1) != 0;
                    mnemonic = match (op21_23, neg) {
                        (0, false) => "cmp.eq",
                        (0, true) => "cmp.ne",
                        (2, false) => "cmp.gt",
                        (2, true) => "cmp.le",
                        (3, false) => "cmp.gtu",
                        (3, true) => "cmp.leu",
                        _ => "cmp.eq",
                    }
                    .into();
                    operands = format!("{pd}, {rs}, {rt}");
                }
                0xF3 => {
                    produced_reg = Some(rd);
                    mnemonic = match op21_23 {
                        0 => "add",
                        1 => "sub",
                        _ => "add",
                    }
                    .into();
                    if op21_23 == 1 {
                        operands = format!("{rd}, {rt}, {rs}");
                    } else {
                        operands = format!("{rd}, {rs}, {rt}");
                    }
                }
                0xF4 => {
                    // Rd = mux(Pu, Rs, Rt)
                    produced_reg = Some(rd);
                    let pu = pred_name((w >> 5) & 3);
                    mnemonic = "mux".into();
                    operands = format!("{rd}, {pu}, {rs}, {rt}");
                }
                0xF5 => {
                    let rdd = reg_pair_name(rd_idx);
                    mnemonic = "combine".into();
                    operands = format!("{rdd}, {rs}, {rt}");
                }
                0xF9 | 0xFB => {
                    // Predicated ALU: if ([!]Pu[.new]) Rd = add/sub/and/or/xor(Rs, Rt)
                    produced_reg = Some(rd);
                    let pu = pred_name((w >> 5) & 3);
                    let neg = ((w >> 7) & 1) != 0;
                    let pnew = ((w >> 13) & 1) != 0;
                    let ps = match (neg, pnew) {
                        (false, false) => pu.to_string(),
                        (true, false) => format!("!{pu}"),
                        (false, true) => format!("{pu}.new"),
                        (true, true) => format!("!{pu}.new"),
                    };
                    let alu_op = if top8 == 0xFB {
                        if (op21_23 & 1) != 0 { "sub" } else { "add" }
                    } else {
                        match op21_23 {
                            0 => "and",
                            1 => "or",
                            3 => "xor",
                            _ => "add",
                        }
                    };
                    mnemonic = format!("if_{alu_op}");
                    operands = format!("{ps}, {rd}, {rs}, {rt}");
                }
                _ => {
                    produced_reg = Some(rd);
                    mnemonic = "alu32".into();
                    operands = format!("{rd}, {rs}, {rt}");
                }
            }
        }
        _ => {
            mnemonic = format!("hx_op_{iclass:x}");
            operands = format!("0x{w:08x}");
        }
    }

    if let Some(reg) = produced_reg {
        record_slot_dest(state, reg);
    } else {
        state.slot_count = state.slot_count.saturating_add(1);
    }

    if packet_ends {
        append_endloop_tag(&mut operands, state);
        pkt_flags |= PKT_END;
        if state.endloop0 {
            pkt_flags |= PKT_ENDLOOP0;
        }
        if state.endloop1 {
            pkt_flags |= PKT_ENDLOOP1;
        }
        *state = HexagonPacketState::default();
    } else {
        state.word_idx = cur_word_idx.saturating_add(1);
    }

    Some(Instruction {
        address,
        size: 4,
        mnemonic,
        operands,
        flow,
        target,
        data_target,
        delay_slots: 0,
        packet_flags: pkt_flags,
        sleigh: None,
        structured: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_existing_hexagon_sequence_and_jumpr_lr() {
        let mut st = HexagonPacketState::default();
        let jumpr_lr = 0x529F_C000u32.to_le_bytes();
        let insn = decode_one(&jumpr_lr, 0x1000, &mut st).expect("decode jumpr r31");
        assert_eq!(insn.mnemonic, "jumpr");
        assert_eq!(insn.operands, "r31");
        assert_eq!(insn.flow, Flow::Return);
        assert_eq!(insn.packet_flags, PKT_START | PKT_END);
    }

    #[test]
    fn decodes_vliw_packet_immext_call_loop0_and_duplex() {
        let words: [u32; 7] = [
            0x0001_48D1, // immext(#0x123440) (pp=01)
            0x4160_3FC0, // duplex r0=add(r0,##0x123456); jumpr r31 (pp=00)
            0x6007_4208, // loop0(0x102c, r7) at pkt=0x1008 (pp=01)
            0x5BFF_FFE0, // call pkt_pc-0x40 at 0x100c (pp=11, pkt_pc=0x1008)
            0x7F00_8000, // nop :endloop0 (pp=10)
            0x7F00_C000, // nop :endloop0 (pp=11)
            0x3E06_1F40, // duplex memd_ld; dealloc_return (pp=00)
        ];
        let mut bytes = Vec::new();
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut st = HexagonPacketState::default();
        let mut decoded = Vec::new();
        for i in 0..words.len() {
            decoded.push(
                decode_one(&bytes[i * 4..], 0x1000 + (i as u64) * 4, &mut st).expect("decode word"),
            );
        }
        assert_eq!(decoded[0].mnemonic, "immext");
        assert_eq!(decoded[1].mnemonic, "jumpr");
        assert!(decoded[1].operands.contains("0x123456"));
        assert_eq!(decoded[1].flow, Flow::Return);
        assert_eq!(decoded[2].mnemonic, "loop0");
        assert_eq!(decoded[2].data_target, Some(0x1008 + 9 * 4));
        assert_eq!(decoded[3].mnemonic, "call");
        assert_eq!(decoded[3].target, Some(0x1008 - 16 * 4));
        assert!(decoded[5].operands.contains(":endloop0"));
        assert_eq!(decoded[6].mnemonic, "dealloc_return");
        assert_eq!(decoded[6].flow, Flow::Return);
    }

    #[test]
    fn decodes_signed_11bit_load_store_offsets_and_memd_pairs() {
        let mut st = HexagonPacketState::default();
        // r0 = memw(r1 + #0x100) -> 0x9181c800
        let ld_pos = decode_one(&0x9181_C800u32.to_le_bytes(), 0x1000, &mut st).unwrap();
        assert_eq!(ld_pos.mnemonic, "memw_ld");
        assert_eq!(ld_pos.operands, "r0, r1, #0x100");
        // r3 = memw(r18 + #-0x10) -> 0x9792ff83
        let ld_neg = decode_one(&0x9792_FF83u32.to_le_bytes(), 0x1004, &mut st).unwrap();
        assert_eq!(ld_neg.mnemonic, "memw_ld");
        assert_eq!(ld_neg.operands, "r3, r18, #-0x10");
        // memd(r29 + #-0x10) = r17:16 -> 0xa7dd70fe (pp=01) -> ends on 0xa1ddd203
        let st_neg = decode_one(&0xA7DD_F0FEu32.to_le_bytes(), 0x1008, &mut st).unwrap();
        assert_eq!(st_neg.mnemonic, "memd_st");
        assert_eq!(st_neg.operands, "r29, #-0x10, r17:16");
    }

    #[test]
    fn decodes_clang_o2_crypto_opcodes_without_fallback() {
        let words: [u32; 9] = [
            0x3A80_E404, // r4 = memw(r0+r4<<#0x2)
            0x3C50_D040, // memw(r16+#0x80) = #0x40
            0x8D26_480F, // r15 = extractu(r6,#0x8,#0x8)
            0x8C83_40E3, // r3 = swiz(r3)
            0x8E86_4824, // r4 ^= lsr(r6,#0x8)
            0x88C0_5084, // r5:4 = bitsplit(r0,#0x10)
            0xD5A0_C280, // r0 = minu(r2,r0)
            0xF402_C320, // r0 = mux(p1,r2,r3)
            0xED41_C220, // r0 = mpyu(r1,r2)
        ];
        let mut st = HexagonPacketState::default();
        for (idx, &w) in words.iter().enumerate() {
            let insn = decode_one(&w.to_le_bytes(), 0x2000 + (idx as u64) * 4, &mut st).unwrap();
            assert!(
                !matches!(
                    insn.mnemonic.as_str(),
                    "alu32" | "shift" | "alu_imm" | "hx_op_3"
                ),
                "unexpected fallback on 0x{w:08x}: {insn:?}"
            );
        }
    }

    #[test]
    fn duplex_immext_applies_only_to_slot1_and_endloop1_requires_word1() {
        let mut st = HexagonPacketState::default();
        let imm = decode_one(&0x0001_48D1u32.to_le_bytes(), 0x1000, &mut st).unwrap();
        assert_eq!(imm.packet_flags, PKT_START);
        let dup = decode_one(&0x4160_3FC0u32.to_le_bytes(), 0x1004, &mut st).unwrap();
        assert_ne!(dup.packet_flags & PKT_END, 0);
        assert_ne!(dup.packet_flags & PKT_DUPLEX, 0);
        assert!(dup.operands.contains("0x123456"));
        // Slot 0 (jumpr r31) must not have absorbed immext
        assert!(dup.operands.ends_with("; jumpr r31"));

        // pp=0b10 on word 0 sets endloop0, pp=0b10 on word 1 sets endloop1
        let w0 = decode_one(&0x7F00_8000u32.to_le_bytes(), 0x2000, &mut st).unwrap();
        assert_eq!(w0.packet_flags, PKT_START);
        let w1 = decode_one(&0x7F00_8000u32.to_le_bytes(), 0x2004, &mut st).unwrap();
        assert_eq!(w1.packet_flags, 0);
        let w2 = decode_one(&0x7F00_C000u32.to_le_bytes(), 0x2008, &mut st).unwrap();
        assert_eq!(w2.packet_flags, PKT_END | PKT_ENDLOOP0 | PKT_ENDLOOP1);
        assert!(w2.operands.contains(":endloop0 :endloop1"));
    }

    #[test]
    fn decodes_predicated_load_and_new_value_store() {
        let mut st = HexagonPacketState::default();
        // { r1 = memw(r29+#0x4); memw(r16+#0x2c) = r1.new }
        let w0 = decode_one(&0x919D_4021u32.to_le_bytes(), 0x3000, &mut st).unwrap();
        assert_eq!(w0.mnemonic, "memw_ld");
        assert_eq!(w0.packet_flags, PKT_START);
        let w1 = decode_one(&0xA1B0_D20Bu32.to_le_bytes(), 0x3004, &mut st).unwrap();
        assert_eq!(w1.mnemonic, "memw_st");
        assert_eq!(w1.operands, "r16, #0x2c, r1.new");
        assert_eq!(w1.packet_flags, PKT_END);
    }

    #[test]
    fn decodes_mux_imm_and_sub_imm_lhs() {
        let mut st = HexagonPacketState::default();
        let sub_lhs = decode_one(&0x7642_C081u32.to_le_bytes(), 0x4000, &mut st).unwrap();
        assert_eq!(sub_lhs.mnemonic, "sub_imm_lhs");
        assert_eq!(sub_lhs.operands, "r1, #0x4, r2");
        let mux_ii = decode_one(&0x7A00_D5E0u32.to_le_bytes(), 0x4004, &mut st).unwrap();
        assert_eq!(mux_ii.mnemonic, "mux");
        assert!(mux_ii.operands.starts_with("r0, p0, "));
    }

    #[test]
    fn decodes_clang_o2_bitfield_encodings_accurately() {
        let mut st = HexagonPacketState::default();
        // add(pc, ##0xfffee290) preceded by immext(0xfffee280)
        let ext_pc = decode_one(&0x0FFF_7B8Au32.to_le_bytes(), 0x21e28, &mut st).unwrap();
        assert_eq!(ext_pc.mnemonic, "immext");
        let add_pc = decode_one(&0x6A49_4800u32.to_le_bytes(), 0x21e2c, &mut st).unwrap();
        assert_eq!(add_pc.mnemonic, "add_pc");
        assert_eq!(add_pc.data_target, Some(0x100b8));

        // 0x75814600 -> p0 = cmp.gtu(r1, #0x30) (without ext; u9=0x30)
        let cmp_gtu = decode_one(&0x7581_4600u32.to_le_bytes(), 0x2000, &mut st).unwrap();
        assert_eq!(cmp_gtu.mnemonic, "cmp.gtu");
        assert_eq!(cmp_gtu.operands, "p0, r1, #0x30");

        // 0x75217fe0 -> p0 = cmp.eq(r1, #-0x1)
        let cmp_neg1 = decode_one(&0x7521_7FE0u32.to_le_bytes(), 0x2004, &mut st).unwrap();
        assert_eq!(cmp_neg1.mnemonic, "cmp.eq");
        assert_eq!(cmp_neg1.operands, "p0, r1, #-0x1");

        // 0x3a80e404 -> memw_ld_idx r4, r0, r4, #0x2
        let ld_idx = decode_one(&0x3A80_E404u32.to_le_bytes(), 0x2008, &mut st).unwrap();
        assert_eq!(ld_idx.mnemonic, "memw_ld_idx");
        assert_eq!(ld_idx.operands, "r4, r0, r4, #0x2");

        // 0x3c50d040 -> memw_st_imm r16, #0x80, #0x40
        let st_imm = decode_one(&0x3C50_D040u32.to_le_bytes(), 0x200c, &mut st).unwrap();
        assert_eq!(st_imm.mnemonic, "memw_st_imm");
        assert_eq!(st_imm.operands, "r16, #0x80, #0x40");

        // 0x69004130 -> loop0(0x..., #0x4)
        let lp = decode_one(&0x6900_4130u32.to_le_bytes(), 0x2010, &mut st).unwrap();
        assert_eq!(lp.mnemonic, "loop0");
        assert!(lp.operands.ends_with(", #0x4"), "got {}", lp.operands);

        // 0x7a576000 -> r0 = mux(p0, #0x0, #-0x51)
        let mux_f = decode_one(&0x7A57_6000u32.to_le_bytes(), 0x2014, &mut st).unwrap();
        assert_eq!(mux_f.mnemonic, "mux");
        assert_eq!(mux_f.operands, "r0, p0, #0x0, #-0x51");

        // 0x80004352 -> r19:18 = asl(r1:0, #0x3)
        let asl_p = decode_one(&0x8000_4352u32.to_le_bytes(), 0x2018, &mut st).unwrap();
        assert_eq!(asl_p.mnemonic, "asl_p");
        assert_eq!(asl_p.operands, "r19:18, r1:0, #0x3");

        // 0xde03c384 -> addi_asl r3, #0x8, #0x3
        let addi_asl = decode_one(&0xDE03_C384u32.to_le_bytes(), 0x201c, &mut st).unwrap();
        assert_eq!(addi_asl.mnemonic, "addi_asl");
        assert_eq!(addi_asl.operands, "r3, #0x8, #0x3");

        // { r3 = add(r2, #-0x3); if (cmp.eq(r3.new, #0x0)) jump ... }
        let p0 = decode_one(&0xBFE2_7FA3u32.to_le_bytes(), 0x21ea0, &mut st).unwrap();
        assert_eq!(p0.mnemonic, "add");
        let p1 = decode_one(&0x2402_C048u32.to_le_bytes(), 0x21ea4, &mut st).unwrap();
        assert_eq!(p1.mnemonic, "if_cmp_jump");
        assert!(
            p1.operands.starts_with("if (cmp.eq(r3.new,#0x0))"),
            "got {}",
            p1.operands
        );

        // Duplex SL2_loadrd_sp / SS2_stored_sp + if_dealloc_return predicates
        let dup_ld = decode_one(&0x1010_3E04u32.to_le_bytes(), 0x5000, &mut st).unwrap();
        assert_eq!(
            dup_ld.operands,
            "r0 = memub(r1+#0x0); r17:16 = memd(r29+#0x0)"
        );
        let dup_st = decode_one(&0xEBF4_1C10u32.to_le_bytes(), 0x5004, &mut st).unwrap();
        assert_eq!(
            dup_st.operands,
            "memd(r29+#-0x10) = r17:16; allocframe(#0x8)"
        );
        let ret_t = decode_one(&0x961E_D81Eu32.to_le_bytes(), 0x5008, &mut st).unwrap();
        assert_eq!(ret_t.mnemonic, "if_dealloc_return");
        assert_eq!(ret_t.operands, "p0.new");
        let ret_nt = decode_one(&0x961E_F81Eu32.to_le_bytes(), 0x500c, &mut st).unwrap();
        assert_eq!(ret_nt.mnemonic, "if_dealloc_return");
        assert_eq!(ret_nt.operands, "!p0.new");

        // 0x8e83c822 -> sh_xor r2, lsr, r3, #0x8 (must be lsr, not asr)
        let shx = decode_one(&0x8E83_C822u32.to_le_bytes(), 0x5010, &mut st).unwrap();
        assert_eq!(shx.mnemonic, "sh_xor");
        assert_eq!(shx.operands, "r2, lsr, r3, #0x8");

        // A2_tfrsi negative s16 (0x78df75e0 -> r0 = #-0x51, 0x78df7ff2 -> r18 = #-0x1)
        let tfr_neg = decode_one(&0x78DF_75E0u32.to_le_bytes(), 0x5014, &mut st).unwrap();
        assert_eq!(tfr_neg.mnemonic, "imm_mov");
        assert_eq!(tfr_neg.operands, "r0, #-0x51");
        let tfr_neg1 = decode_one(&0x78DF_7FF2u32.to_le_bytes(), 0x5018, &mut st).unwrap();
        assert_eq!(tfr_neg1.mnemonic, "imm_mov");
        assert_eq!(tfr_neg1.operands, "r18, #-0x1");

        // Duplex SL2_loadw_sp (0x4c103c13), SS2_storew_sp (0x6c102a8f), SA1_combineii (0x28053c23)
        let dup_lw = decode_one(&0x4C10_3C13u32.to_le_bytes(), 0x501c, &mut st).unwrap();
        assert_eq!(dup_lw.operands, "r0 = add(r29,#0x4); r3 = memw(r29+#0x4)");
        let dup_sw = decode_one(&0x6C00_28DDu32.to_le_bytes(), 0x5020, &mut st).unwrap();
        assert_eq!(dup_sw.operands, "r0 = add(r29,#0x0); memw(r29+#0x34) = r21");
        let dup_ci = decode_one(&0x2805_3C23u32.to_le_bytes(), 0x5024, &mut st).unwrap();
        assert_eq!(dup_ci.operands, "r5 = #0x0; r7:6 = combine(#0x0,#0x1)");
        let dup_sb = decode_one(&0xF206_1207u32.to_le_bytes(), 0x5028, &mut st).unwrap();
        assert_eq!(dup_sb.operands, "memb(r0+#0x6) = #0; memb(r0+#0x7) = #0");
        let dup_sw1 = decode_one(&0xF106_1107u32.to_le_bytes(), 0x502c, &mut st).unwrap();
        assert_eq!(dup_sw1.operands, "memw(r0+#0x18) = #1; memw(r0+#0x1c) = #1");
        let comb_ii = decode_one(&0x7C00_402Eu32.to_le_bytes(), 0x5030, &mut st).unwrap();
        assert_eq!(comb_ii.mnemonic, "combine");
        assert_eq!(comb_ii.operands, "r15:14, #0x1, #0x0");
        let subp = decode_one(&0xD326_4EE6u32.to_le_bytes(), 0x5034, &mut st).unwrap();
        assert_eq!(subp.mnemonic, "sub_p");
        assert_eq!(subp.operands, "r7:6, r15:14, r7:6");
        let nbclr = decode_one(&0x85A0_7F00u32.to_le_bytes(), 0x5038, &mut st).unwrap();
        assert_eq!(nbclr.mnemonic, "not_bitsclr");
        assert_eq!(nbclr.operands, "p0, r0, #0x3f");
        let sh_rol = decode_one(&0x8E85_D369u32.to_le_bytes(), 0x503c, &mut st).unwrap();
        assert_eq!(sh_rol.mnemonic, "sh_xor");
        assert_eq!(sh_rol.operands, "r9, rol, r5, #0x13");
        let ef_ao = decode_one(&0xEF46_4527u32.to_le_bytes(), 0x5040, &mut st).unwrap();
        assert_eq!(ef_ao.mnemonic, "and_or_acc");
        let ef_oa = decode_one(&0xEF46_4567u32.to_le_bytes(), 0x5044, &mut st).unwrap();
        assert_eq!(ef_oa.mnemonic, "or_and_acc");
        let sb = decode_one(&0x8CC5_C30Du32.to_le_bytes(), 0x5048, &mut st).unwrap();
        assert_eq!(sb.mnemonic, "setbit");
        assert_eq!(sb.operands, "r13, r5, #0x3");
        let cb = decode_one(&0x8CC5_C32Du32.to_le_bytes(), 0x504c, &mut st).unwrap();
        assert_eq!(cb.mnemonic, "clrbit");
        assert_eq!(cb.operands, "r13, r5, #0x3");
        let tb = decode_one(&0x8CC5_C34Du32.to_le_bytes(), 0x5050, &mut st).unwrap();
        assert_eq!(tb.mnemonic, "togglebit");
        assert_eq!(tb.operands, "r13, r5, #0x3");
        let dup_seti = decode_one(&0x2B82_3D80u32.to_le_bytes(), 0x5054, &mut st).unwrap();
        assert_eq!(dup_seti.operands, "r2 = #0x38; r1:0 = combine(#0,r16)");
        let add_lsr = decode_one(&0xDE00_C61Cu32.to_le_bytes(), 0x5058, &mut st).unwrap();
        assert_eq!(add_lsr.mnemonic, "addi_lsr");
        assert_eq!(add_lsr.operands, "r0, #0x1, #0x6");
    }
}
