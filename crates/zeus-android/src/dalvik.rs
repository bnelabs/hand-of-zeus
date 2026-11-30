//! Complete Dalvik bytecode disassembler (Smali), payload decoder, and CFG builder.

use crate::arsc::ResourceTable;
use crate::dex::{DexCodeItem, DexFile, descriptor_to_java};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DalvikRefKind {
    String,
    Type,
    Field,
    Method,
    CallSite,
    Proto,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwitchCase {
    pub key: i32,
    pub target_pc: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum DalvikPayload {
    PackedSwitch {
        cases: Vec<SwitchCase>,
    },
    SparseSwitch {
        cases: Vec<SwitchCase>,
    },
    FillArrayData {
        element_width: u16,
        elements: Vec<i64>,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DalvikInsn {
    pub pc: u32,
    pub size_units: usize,
    pub opcode: u8,
    pub mnemonic: String,
    pub regs: Vec<u16>,
    pub imm: Option<i64>,
    pub ref_kind: Option<DalvikRefKind>,
    pub ref_idx: Option<u32>,
    pub ref_secondary_idx: Option<u32>,
    pub targets: Vec<u32>,
    pub is_branch: bool,
    pub is_unconditional: bool,
    pub is_return: bool,
    pub is_throw: bool,
    pub is_switch: bool,
    pub is_fill_array: bool,
    pub text: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resource_hint: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DalvikBlock {
    pub id: usize,
    pub start_pc: u32,
    pub end_pc: u32,
    pub insns: Vec<DalvikInsn>,
    pub successors: Vec<usize>,
    pub predecessors: Vec<usize>,
    pub catch_targets: Vec<(Option<String>, usize)>,
}

#[derive(Clone, Debug)]
pub struct DalvikCfg {
    pub blocks: Vec<DalvikBlock>,
    pub payloads: BTreeMap<u32, DalvikPayload>,
}

#[derive(Clone, Copy)]
enum Fmt {
    F10x,
    F12x,
    F11n,
    F11x,
    F10t,
    F20t,
    F22x,
    F21t,
    F21s,
    F21h,
    F21c(DalvikRefKind),
    F23x,
    F22b,
    F22t,
    F22s,
    F22c(DalvikRefKind),
    F30t,
    F32x,
    F31i,
    F31t,
    F31c(DalvikRefKind),
    F35c(DalvikRefKind),
    F3rc(DalvikRefKind),
    F45cc,
    F4rcc,
    F51l,
    QuickField,
    QuickInvoke(bool),
}

pub fn disassemble_code(
    dex: &DexFile,
    code: &DexCodeItem,
    resources: Option<&ResourceTable>,
) -> (Vec<DalvikInsn>, BTreeMap<u32, DalvikPayload>) {
    let insns = &code.insns;
    let mut payloads = BTreeMap::new();
    let mut decoded = Vec::new();
    let mut pc = 0usize;

    // First pass: decode instructions and discover payload tables referenced by switch/fill-array-data.
    let mut payload_pcs = BTreeSet::new();
    while pc < insns.len() {
        let word = insns[pc];
        if (word == 0x0100 || word == 0x0200 || word == 0x0300)
            && let Some((payload, len)) = decode_payload(insns, pc)
        {
            payloads.insert(pc as u32, payload);
            pc += len.max(1);
            continue;
        }
        let op = (word & 0xFF) as u8;
        let (mnemonic, fmt) = opcode_spec(op);
        let len = fmt_size(fmt);
        if pc + len > insns.len() {
            break;
        }
        let insn = decode_one(dex, insns, pc, op, mnemonic, fmt, resources);
        if (insn.is_switch || insn.is_fill_array)
            && let Some(&target) = insn.targets.first()
            && (target as usize) < insns.len()
        {
            payload_pcs.insert(target);
        }
        pc += insn.size_units.max(1);
        decoded.push(insn);
    }

    for target_pc in payload_pcs {
        if !payloads.contains_key(&target_pc)
            && let Some((payload, _)) = decode_payload(insns, target_pc as usize)
        {
            payloads.insert(target_pc, payload);
        }
    }

    // Attach switch case targets to switch instructions.
    for insn in &mut decoded {
        if insn.is_switch
            && let Some(&pay_pc) = insn.targets.first()
            && let Some(
                DalvikPayload::PackedSwitch { cases } | DalvikPayload::SparseSwitch { cases },
            ) = payloads.get(&pay_pc)
        {
            let base_pc = insn.pc;
            let mut resolved = Vec::with_capacity(cases.len());
            for c in cases {
                resolved.push(base_pc.wrapping_add_signed(c.target_pc as i32));
            }
            insn.imm = Some(i64::from(pay_pc));
            insn.targets = resolved;
        }
    }

    // Filter out payload pseudo-instructions if any fell inline before payload discovery.
    decoded.retain(|i| !payloads.contains_key(&i.pc));
    (decoded, payloads)
}

pub fn format_smali(
    dex: &DexFile,
    code: &DexCodeItem,
    resources: Option<&ResourceTable>,
) -> Vec<String> {
    let (insns, payloads) = disassemble_code(dex, code, resources);
    let mut lines = Vec::new();
    let line_map = code.debug.as_ref().map(|d| &d.line_table);
    for insn in &insns {
        if let Some(lt) = line_map
            && let Some(&line) = lt.get(&insn.pc)
        {
            lines.push(format!("    .line {line}"));
        }
        let mut s = format!("    0x{:04X}: {}", insn.pc, insn.text);
        if let Some(hint) = &insn.resource_hint {
            let _ = write!(s, "  # {hint}");
        }
        lines.push(s);
    }
    for (pc, payload) in &payloads {
        match payload {
            DalvikPayload::PackedSwitch { cases } => {
                lines.push(format!(
                    "    0x{pc:04X}: .packed-switch ({} cases)",
                    cases.len()
                ));
            }
            DalvikPayload::SparseSwitch { cases } => {
                lines.push(format!(
                    "    0x{pc:04X}: .sparse-switch ({} cases)",
                    cases.len()
                ));
            }
            DalvikPayload::FillArrayData {
                element_width,
                elements,
            } => {
                lines.push(format!(
                    "    0x{pc:04X}: .array-data {element_width} ({} elems)",
                    elements.len()
                ));
            }
        }
    }
    lines
}

pub fn build_cfg(
    dex: &DexFile,
    code: &DexCodeItem,
    resources: Option<&ResourceTable>,
) -> DalvikCfg {
    let (insns, payloads) = disassemble_code(dex, code, resources);
    if insns.is_empty() {
        return DalvikCfg {
            blocks: Vec::new(),
            payloads,
        };
    }

    let mut leaders = BTreeSet::new();
    leaders.insert(insns[0].pc);
    for (idx, insn) in insns.iter().enumerate() {
        if insn.is_branch || insn.is_switch || insn.is_return || insn.is_throw {
            for &t in &insn.targets {
                leaders.insert(t);
            }
            if let Some(next) = insns.get(idx + 1) {
                leaders.insert(next.pc);
            }
        }
    }
    for t in &code.tries {
        leaders.insert(t.start_addr);
        leaders.insert(t.start_addr.saturating_add(u32::from(t.insn_count)));
        for (_, h_pc) in &t.handlers {
            leaders.insert(*h_pc);
        }
        if let Some(all_pc) = t.catch_all_addr {
            leaders.insert(all_pc);
        }
    }

    let pc_to_idx: BTreeMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, insn)| (insn.pc, i))
        .collect();
    let mut blocks: Vec<DalvikBlock> = Vec::new();
    let leader_list: Vec<u32> = leaders
        .into_iter()
        .filter(|pc| pc_to_idx.contains_key(pc))
        .collect();

    let mut pc_to_block: BTreeMap<u32, usize> = BTreeMap::new();
    for (b_idx, &start_pc) in leader_list.iter().enumerate() {
        pc_to_block.insert(start_pc, b_idx);
    }

    for (b_idx, &start_pc) in leader_list.iter().enumerate() {
        let start_i = pc_to_idx[&start_pc];
        let end_pc = leader_list.get(b_idx + 1).copied().unwrap_or(u32::MAX);
        let mut body = Vec::new();
        for insn in &insns[start_i..] {
            if insn.pc >= end_pc {
                break;
            }
            body.push(insn.clone());
        }
        let last_end = body.last().map_or(start_pc, |i| i.pc + i.size_units as u32);
        blocks.push(DalvikBlock {
            id: b_idx,
            start_pc,
            end_pc: last_end,
            insns: body,
            successors: Vec::new(),
            predecessors: Vec::new(),
            catch_targets: Vec::new(),
        });
    }

    let num_blocks = blocks.len();
    for (b_idx, blk) in blocks.iter_mut().enumerate() {
        let mut succs = Vec::new();
        if let Some(last) = blk.insns.last().cloned() {
            if last.is_return || last.is_throw {
                // no normal fallthrough
            } else if last.is_switch {
                for &t in &last.targets {
                    if let Some(&tb) = pc_to_block.get(&t)
                        && !succs.contains(&tb)
                    {
                        succs.push(tb);
                    }
                }
                if b_idx + 1 < num_blocks && !succs.contains(&(b_idx + 1)) {
                    succs.push(b_idx + 1);
                }
            } else if last.is_branch {
                for &t in &last.targets {
                    if let Some(&tb) = pc_to_block.get(&t)
                        && !succs.contains(&tb)
                    {
                        succs.push(tb);
                    }
                }
                if !last.is_unconditional && b_idx + 1 < num_blocks && !succs.contains(&(b_idx + 1))
                {
                    succs.push(b_idx + 1);
                }
            } else if b_idx + 1 < num_blocks {
                succs.push(b_idx + 1);
            }
        }
        let b_start = blk.start_pc;
        let mut catches = Vec::new();
        for t in &code.tries {
            let t_end = t.start_addr.saturating_add(u32::from(t.insn_count));
            if b_start >= t.start_addr && b_start < t_end {
                for (ty, h_pc) in &t.handlers {
                    if let Some(&hb) = pc_to_block.get(h_pc) {
                        catches.push((ty.clone(), hb));
                    }
                }
                if let Some(all_pc) = t.catch_all_addr
                    && let Some(&hb) = pc_to_block.get(&all_pc)
                {
                    catches.push((None, hb));
                }
            }
        }
        blk.successors = succs;
        blk.catch_targets = catches;
    }

    for b_idx in 0..num_blocks {
        let succs = blocks[b_idx].successors.clone();
        for s in succs {
            if !blocks[s].predecessors.contains(&b_idx) {
                blocks[s].predecessors.push(b_idx);
            }
        }
        let catches: Vec<usize> = blocks[b_idx]
            .catch_targets
            .iter()
            .map(|(_, hb)| *hb)
            .collect();
        for hb in catches {
            if !blocks[hb].predecessors.contains(&b_idx) {
                blocks[hb].predecessors.push(b_idx);
            }
        }
    }

    DalvikCfg { blocks, payloads }
}

fn decode_payload(insns: &[u16], pc: usize) -> Option<(DalvikPayload, usize)> {
    let ident = *insns.get(pc)?;
    let size = usize::from(*insns.get(pc + 1)?);
    let avail = insns.len().saturating_sub(pc);
    match ident {
        0x0100 => {
            if avail < 4 {
                return None;
            }
            let first_key = i32::from_le_bytes([
                (insns.get(pc + 2)? & 0xFF) as u8,
                (insns.get(pc + 2)? >> 8) as u8,
                (insns.get(pc + 3)? & 0xFF) as u8,
                (insns.get(pc + 3)? >> 8) as u8,
            ]);
            let bounded = size.min(avail.saturating_sub(4) / 2).min(4096);
            let mut cases = Vec::with_capacity(bounded);
            for i in 0..bounded {
                let w0 = *insns.get(pc + 4 + i * 2)?;
                let w1 = *insns.get(pc + 5 + i * 2)?;
                let rel = (u32::from(w1) << 16) | u32::from(w0);
                cases.push(SwitchCase {
                    key: first_key.wrapping_add(i as i32),
                    target_pc: rel,
                });
            }
            Some((DalvikPayload::PackedSwitch { cases }, 4 + bounded * 2))
        }
        0x0200 => {
            if avail < 2 {
                return None;
            }
            let bounded = size.min(avail.saturating_sub(2) / 4).min(4096);
            let mut cases = Vec::with_capacity(bounded);
            for i in 0..bounded {
                let k0 = *insns.get(pc + 2 + i * 2)?;
                let k1 = *insns.get(pc + 3 + i * 2)?;
                let key = ((u32::from(k1) << 16) | u32::from(k0)) as i32;
                let t0 = *insns.get(pc + 2 + size * 2 + i * 2)?;
                let t1 = *insns.get(pc + 3 + size * 2 + i * 2)?;
                let rel = (u32::from(t1) << 16) | u32::from(t0);
                cases.push(SwitchCase {
                    key,
                    target_pc: rel,
                });
            }
            Some((DalvikPayload::SparseSwitch { cases }, 2 + bounded * 4))
        }
        0x0300 => {
            if avail < 4 {
                return None;
            }
            let elem_width = *insns.get(pc + 1)?;
            let count =
                ((u32::from(*insns.get(pc + 3)?) << 16) | u32::from(*insns.get(pc + 2)?)) as usize;
            let total_bytes = count.saturating_mul(usize::from(elem_width));
            let total_words = total_bytes
                .div_ceil(2)
                .min(avail.saturating_sub(4))
                .min(16_384);
            let mut raw_bytes = Vec::with_capacity(total_words * 2);
            for i in 0..total_words {
                let w = insns.get(pc + 4 + i).copied().unwrap_or(0);
                raw_bytes.push((w & 0xFF) as u8);
                raw_bytes.push((w >> 8) as u8);
            }
            let w = usize::from(elem_width.max(1));
            let max_elems = (raw_bytes.len() / w).min(count).min(4096);
            let mut elements = Vec::with_capacity(max_elems);
            for chunk in raw_bytes.chunks(w).take(max_elems) {
                let mut v = 0i64;
                for (bi, &b) in chunk.iter().enumerate() {
                    if bi < 8 {
                        v |= i64::from(b) << (bi * 8);
                    }
                }
                elements.push(v);
            }
            Some((
                DalvikPayload::FillArrayData {
                    element_width: elem_width,
                    elements,
                },
                4 + total_words,
            ))
        }
        _ => None,
    }
}

fn fmt_size(fmt: Fmt) -> usize {
    match fmt {
        Fmt::F10x | Fmt::F12x | Fmt::F11n | Fmt::F11x | Fmt::F10t => 1,
        Fmt::F20t
        | Fmt::F22x
        | Fmt::F21t
        | Fmt::F21s
        | Fmt::F21h
        | Fmt::F21c(_)
        | Fmt::F23x
        | Fmt::F22b
        | Fmt::F22t
        | Fmt::F22s
        | Fmt::F22c(_)
        | Fmt::QuickField => 2,
        Fmt::F30t
        | Fmt::F32x
        | Fmt::F31i
        | Fmt::F31t
        | Fmt::F31c(_)
        | Fmt::F35c(_)
        | Fmt::F3rc(_)
        | Fmt::QuickInvoke(_) => 3,
        Fmt::F45cc | Fmt::F4rcc => 4,
        Fmt::F51l => 5,
    }
}

fn decode_one(
    dex: &DexFile,
    insns: &[u16],
    pc: usize,
    op: u8,
    mnemonic: &str,
    fmt: Fmt,
    resources: Option<&ResourceTable>,
) -> DalvikInsn {
    let w0 = insns[pc];
    let size_units = fmt_size(fmt);
    let mut regs = Vec::new();
    let mut imm: Option<i64> = None;
    let mut ref_kind = None;
    let mut ref_idx = None;
    let mut ref_secondary_idx = None;
    let mut targets = Vec::new();
    let mut resource_hint = None;

    let is_return = matches!(op, 0x0E..=0x11);
    let is_throw = op == 0x27;
    let is_switch = matches!(op, 0x2B | 0x2C);
    let is_fill_array = op == 0x26;
    let is_unconditional = matches!(op, 0x28..=0x2A);
    let is_branch = is_unconditional || matches!(op, 0x32..=0x3D);

    let pc32 = pc as u32;
    let text = match fmt {
        Fmt::F10x => mnemonic.to_owned(),
        Fmt::F12x => {
            let a = (w0 >> 8) & 0xF;
            let b = (w0 >> 12) & 0xF;
            regs.push(a);
            regs.push(b);
            format!("{mnemonic} v{a}, v{b}")
        }
        Fmt::F11n => {
            let a = (w0 >> 8) & 0xF;
            let b = (((w0 >> 12) as i8) << 4 >> 4) as i64;
            regs.push(a);
            imm = Some(b);
            format!("{mnemonic} v{a}, #{b}")
        }
        Fmt::F11x => {
            let a = (w0 >> 8) & 0xFF;
            regs.push(a);
            format!("{mnemonic} v{a}")
        }
        Fmt::F10t => {
            let rel = ((w0 >> 8) as i8) as i32;
            let tgt = pc32.wrapping_add_signed(rel);
            targets.push(tgt);
            format!("{mnemonic} 0x{tgt:04X}")
        }
        Fmt::F20t => {
            let rel = (insns[pc + 1] as i16) as i32;
            let tgt = pc32.wrapping_add_signed(rel);
            targets.push(tgt);
            format!("{mnemonic} 0x{tgt:04X}")
        }
        Fmt::F22x => {
            let a = (w0 >> 8) & 0xFF;
            let b = insns[pc + 1];
            regs.push(a);
            regs.push(b);
            format!("{mnemonic} v{a}, v{b}")
        }
        Fmt::F21t => {
            let a = (w0 >> 8) & 0xFF;
            let rel = (insns[pc + 1] as i16) as i32;
            let tgt = pc32.wrapping_add_signed(rel);
            regs.push(a);
            targets.push(tgt);
            format!("{mnemonic} v{a}, 0x{tgt:04X}")
        }
        Fmt::F21s => {
            let a = (w0 >> 8) & 0xFF;
            let b = (insns[pc + 1] as i16) as i64;
            regs.push(a);
            imm = Some(b);
            format!("{mnemonic} v{a}, #{b}")
        }
        Fmt::F21h => {
            let a = (w0 >> 8) & 0xFF;
            let raw = insns[pc + 1] as i16 as i64;
            let shifted = if op == 0x19 { raw << 48 } else { raw << 16 };
            regs.push(a);
            imm = Some(shifted);
            format!("{mnemonic} v{a}, #0x{shifted:X}")
        }
        Fmt::F21c(kind) => {
            let a = (w0 >> 8) & 0xFF;
            let idx = u32::from(insns[pc + 1]);
            regs.push(a);
            ref_kind = Some(kind);
            ref_idx = Some(idx);
            let r = format_ref(dex, kind, idx);
            format!("{mnemonic} v{a}, {r}")
        }
        Fmt::F23x => {
            let a = (w0 >> 8) & 0xFF;
            let b = insns[pc + 1] & 0xFF;
            let c = (insns[pc + 1] >> 8) & 0xFF;
            regs.extend([a, b, c]);
            format!("{mnemonic} v{a}, v{b}, v{c}")
        }
        Fmt::F22b => {
            let a = (w0 >> 8) & 0xFF;
            let b = insns[pc + 1] & 0xFF;
            let c = ((insns[pc + 1] >> 8) as i8) as i64;
            regs.extend([a, b]);
            imm = Some(c);
            format!("{mnemonic} v{a}, v{b}, #{c}")
        }
        Fmt::F22t => {
            let a = (w0 >> 8) & 0xF;
            let b = (w0 >> 12) & 0xF;
            let rel = (insns[pc + 1] as i16) as i32;
            let tgt = pc32.wrapping_add_signed(rel);
            regs.extend([a, b]);
            targets.push(tgt);
            format!("{mnemonic} v{a}, v{b}, 0x{tgt:04X}")
        }
        Fmt::F22s => {
            let a = (w0 >> 8) & 0xF;
            let b = (w0 >> 12) & 0xF;
            let c = (insns[pc + 1] as i16) as i64;
            regs.extend([a, b]);
            imm = Some(c);
            format!("{mnemonic} v{a}, v{b}, #{c}")
        }
        Fmt::F22c(kind) => {
            let a = (w0 >> 8) & 0xF;
            let b = (w0 >> 12) & 0xF;
            let idx = u32::from(insns[pc + 1]);
            regs.extend([a, b]);
            ref_kind = Some(kind);
            ref_idx = Some(idx);
            let r = format_ref(dex, kind, idx);
            format!("{mnemonic} v{a}, v{b}, {r}")
        }
        Fmt::F30t => {
            let rel = ((u32::from(insns[pc + 2]) << 16) | u32::from(insns[pc + 1])) as i32;
            let tgt = pc32.wrapping_add_signed(rel);
            targets.push(tgt);
            format!("{mnemonic} 0x{tgt:04X}")
        }
        Fmt::F32x => {
            let a = insns[pc + 1];
            let b = insns[pc + 2];
            regs.extend([a, b]);
            format!("{mnemonic} v{a}, v{b}")
        }
        Fmt::F31i => {
            let a = (w0 >> 8) & 0xFF;
            let v = ((u32::from(insns[pc + 2]) << 16) | u32::from(insns[pc + 1])) as i32;
            regs.push(a);
            imm = Some(i64::from(v));
            let vu = v as u32;
            if (0x7f00_0000..0x8000_0000).contains(&vu)
                && let Some(hint) = resources.and_then(|t| t.format_inline(vu))
            {
                resource_hint = Some(hint);
            }
            format!("{mnemonic} v{a}, #0x{vu:X}")
        }
        Fmt::F31t => {
            let a = (w0 >> 8) & 0xFF;
            let rel = ((u32::from(insns[pc + 2]) << 16) | u32::from(insns[pc + 1])) as i32;
            let tgt = pc32.wrapping_add_signed(rel);
            regs.push(a);
            targets.push(tgt);
            format!("{mnemonic} v{a}, 0x{tgt:04X}")
        }
        Fmt::F31c(kind) => {
            let a = (w0 >> 8) & 0xFF;
            let idx = (u32::from(insns[pc + 2]) << 16) | u32::from(insns[pc + 1]);
            regs.push(a);
            ref_kind = Some(kind);
            ref_idx = Some(idx);
            let r = format_ref(dex, kind, idx);
            format!("{mnemonic} v{a}, {r}")
        }
        Fmt::F35c(kind) => {
            let count = usize::from((w0 >> 12) & 0xF).min(5);
            let idx = u32::from(insns[pc + 1]);
            let arg_word = insns[pc + 2];
            let g = (w0 >> 8) & 0xF;
            let candidates = [
                arg_word & 0xF,
                (arg_word >> 4) & 0xF,
                (arg_word >> 8) & 0xF,
                (arg_word >> 12) & 0xF,
                g,
            ];
            for &r in &candidates[..count] {
                regs.push(r);
            }
            ref_kind = Some(kind);
            ref_idx = Some(idx);
            let reg_list: Vec<String> = regs.iter().map(|r| format!("v{r}")).collect();
            format!(
                "{mnemonic} {{{}}}, {}",
                reg_list.join(", "),
                format_ref(dex, kind, idx)
            )
        }
        Fmt::F3rc(kind) => {
            let count = (w0 >> 8) & 0xFF;
            let idx = u32::from(insns[pc + 1]);
            let start = insns[pc + 2];
            for offset in 0..count {
                regs.push(start.saturating_add(offset));
            }
            ref_kind = Some(kind);
            ref_idx = Some(idx);
            let end = start.saturating_add(count.saturating_sub(1));
            format!(
                "{mnemonic} {{v{start} .. v{end}}}, {}",
                format_ref(dex, kind, idx)
            )
        }
        Fmt::F45cc => {
            let count = usize::from((w0 >> 12) & 0xF).min(5);
            let m_idx = u32::from(insns[pc + 1]);
            let arg_word = insns[pc + 2];
            let p_idx = u32::from(insns[pc + 3]);
            let g = (w0 >> 8) & 0xF;
            let candidates = [
                arg_word & 0xF,
                (arg_word >> 4) & 0xF,
                (arg_word >> 8) & 0xF,
                (arg_word >> 12) & 0xF,
                g,
            ];
            for &r in &candidates[..count] {
                regs.push(r);
            }
            ref_kind = Some(DalvikRefKind::Method);
            ref_idx = Some(m_idx);
            ref_secondary_idx = Some(p_idx);
            let reg_list: Vec<String> = regs.iter().map(|r| format!("v{r}")).collect();
            format!(
                "{mnemonic} {{{}}}, {}, {}",
                reg_list.join(", "),
                format_ref(dex, DalvikRefKind::Method, m_idx),
                format_ref(dex, DalvikRefKind::Proto, p_idx),
            )
        }
        Fmt::F4rcc => {
            let count = (w0 >> 8) & 0xFF;
            let m_idx = u32::from(insns[pc + 1]);
            let start = insns[pc + 2];
            let p_idx = u32::from(insns[pc + 3]);
            for offset in 0..count {
                regs.push(start.saturating_add(offset));
            }
            ref_kind = Some(DalvikRefKind::Method);
            ref_idx = Some(m_idx);
            ref_secondary_idx = Some(p_idx);
            let end = start.saturating_add(count.saturating_sub(1));
            format!(
                "{mnemonic} {{v{start} .. v{end}}}, {}, {}",
                format_ref(dex, DalvikRefKind::Method, m_idx),
                format_ref(dex, DalvikRefKind::Proto, p_idx),
            )
        }
        Fmt::F51l => {
            let a = (w0 >> 8) & 0xFF;
            let val = u64::from(insns[pc + 1])
                | (u64::from(insns[pc + 2]) << 16)
                | (u64::from(insns[pc + 3]) << 32)
                | (u64::from(insns[pc + 4]) << 48);
            regs.push(a);
            imm = Some(val as i64);
            format!("{mnemonic} v{a}, #0x{val:X}L")
        }
        Fmt::QuickField => {
            let a = (w0 >> 8) & 0xF;
            let b = (w0 >> 12) & 0xF;
            let field_off = insns[pc + 1];
            regs.extend([a, b]);
            imm = Some(i64::from(field_off));
            format!("{mnemonic} v{a}, v{b}, [obj+0x{field_off:X}]")
        }
        Fmt::QuickInvoke(is_range) => {
            let vtable_idx = insns[pc + 1];
            if is_range {
                let count = (w0 >> 8) & 0xFF;
                let start = insns[pc + 2];
                for offset in 0..count {
                    regs.push(start.saturating_add(offset));
                }
                let end = start.saturating_add(count.saturating_sub(1));
                imm = Some(i64::from(vtable_idx));
                format!("{mnemonic} {{v{start} .. v{end}}}, [vtable#{vtable_idx}]")
            } else {
                let count = usize::from((w0 >> 12) & 0xF).min(5);
                let arg_word = insns[pc + 2];
                let g = (w0 >> 8) & 0xF;
                let candidates = [
                    arg_word & 0xF,
                    (arg_word >> 4) & 0xF,
                    (arg_word >> 8) & 0xF,
                    (arg_word >> 12) & 0xF,
                    g,
                ];
                for &r in &candidates[..count] {
                    regs.push(r);
                }
                imm = Some(i64::from(vtable_idx));
                let reg_list: Vec<String> = regs.iter().map(|r| format!("v{r}")).collect();
                format!(
                    "{mnemonic} {{{}}}, [vtable#{vtable_idx}]",
                    reg_list.join(", ")
                )
            }
        }
    };

    DalvikInsn {
        pc: pc32,
        size_units,
        opcode: op,
        mnemonic: mnemonic.to_owned(),
        regs,
        imm,
        ref_kind,
        ref_idx,
        ref_secondary_idx,
        targets,
        is_branch,
        is_unconditional,
        is_return,
        is_throw,
        is_switch,
        is_fill_array,
        text,
        resource_hint,
    }
}

pub(crate) fn format_ref(dex: &DexFile, kind: DalvikRefKind, idx: u32) -> String {
    let i = idx as usize;
    match kind {
        DalvikRefKind::String => dex
            .strings
            .get(i)
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|| format!("string@{idx}")),
        DalvikRefKind::Type => dex
            .types
            .get(i)
            .map(|t| descriptor_to_java(t))
            .unwrap_or_else(|| format!("type@{idx}")),
        DalvikRefKind::Field => dex
            .fields
            .get(i)
            .map(|f| {
                format!(
                    "{}.{}:{}",
                    descriptor_to_java(&f.class_desc),
                    f.name,
                    descriptor_to_java(&f.type_desc)
                )
            })
            .unwrap_or_else(|| format!("field@{idx}")),
        DalvikRefKind::Method => dex
            .methods
            .get(i)
            .map(|m| {
                let p = dex
                    .protos
                    .get(m.proto_idx)
                    .map(|pr| pr.descriptor())
                    .unwrap_or_default();
                format!("{}.{}{p}", descriptor_to_java(&m.class_desc), m.name)
            })
            .unwrap_or_else(|| format!("method@{idx}")),
        DalvikRefKind::CallSite => dex
            .call_sites
            .get(i)
            .map(|cs| {
                format!(
                    "call_site#{}({})",
                    cs.index,
                    cs.method_name.as_deref().unwrap_or("lambda")
                )
            })
            .unwrap_or_else(|| format!("call_site@{idx}")),
        DalvikRefKind::Proto => dex
            .protos
            .get(i)
            .map(|p| p.descriptor())
            .unwrap_or_else(|| format!("proto@{idx}")),
    }
}

fn opcode_spec(op: u8) -> (&'static str, Fmt) {
    use DalvikRefKind::*;
    use Fmt::*;
    match op {
        0x00 => ("nop", F10x),
        0x01 => ("move", F12x),
        0x02 => ("move/from16", F22x),
        0x03 => ("move/16", F32x),
        0x04 => ("move-wide", F12x),
        0x05 => ("move-wide/from16", F22x),
        0x06 => ("move-wide/16", F32x),
        0x07 => ("move-object", F12x),
        0x08 => ("move-object/from16", F22x),
        0x09 => ("move-object/16", F32x),
        0x0A => ("move-result", F11x),
        0x0B => ("move-result-wide", F11x),
        0x0C => ("move-result-object", F11x),
        0x0D => ("move-exception", F11x),
        0x0E => ("return-void", F10x),
        0x0F => ("return", F11x),
        0x10 => ("return-wide", F11x),
        0x11 => ("return-object", F11x),
        0x12 => ("const/4", F11n),
        0x13 => ("const/16", F21s),
        0x14 => ("const", F31i),
        0x15 => ("const/high16", F21h),
        0x16 => ("const-wide/16", F21s),
        0x17 => ("const-wide/32", F31i),
        0x18 => ("const-wide", F51l),
        0x19 => ("const-wide/high16", F21h),
        0x1A => ("const-string", F21c(String)),
        0x1B => ("const-string/jumbo", F31c(String)),
        0x1C => ("const-class", F21c(Type)),
        0x1D => ("monitor-enter", F11x),
        0x1E => ("monitor-exit", F11x),
        0x1F => ("check-cast", F21c(Type)),
        0x20 => ("instance-of", F22c(Type)),
        0x21 => ("array-length", F12x),
        0x22 => ("new-instance", F21c(Type)),
        0x23 => ("new-array", F22c(Type)),
        0x24 => ("filled-new-array", F35c(Type)),
        0x25 => ("filled-new-array/range", F3rc(Type)),
        0x26 => ("fill-array-data", F31t),
        0x27 => ("throw", F11x),
        0x28 => ("goto", F10t),
        0x29 => ("goto/16", F20t),
        0x2A => ("goto/32", F30t),
        0x2B => ("packed-switch", F31t),
        0x2C => ("sparse-switch", F31t),
        0x2D => ("cmpl-float", F23x),
        0x2E => ("cmpg-float", F23x),
        0x2F => ("cmpl-double", F23x),
        0x30 => ("cmpg-double", F23x),
        0x31 => ("cmp-long", F23x),
        0x32 => ("if-eq", F22t),
        0x33 => ("if-ne", F22t),
        0x34 => ("if-lt", F22t),
        0x35 => ("if-ge", F22t),
        0x36 => ("if-gt", F22t),
        0x37 => ("if-le", F22t),
        0x38 => ("if-eqz", F21t),
        0x39 => ("if-nez", F21t),
        0x3A => ("if-ltz", F21t),
        0x3B => ("if-gez", F21t),
        0x3C => ("if-gtz", F21t),
        0x3D => ("if-lez", F21t),
        0x44 => ("aget", F23x),
        0x45 => ("aget-wide", F23x),
        0x46 => ("aget-object", F23x),
        0x47 => ("aget-boolean", F23x),
        0x48 => ("aget-byte", F23x),
        0x49 => ("aget-char", F23x),
        0x4A => ("aget-short", F23x),
        0x4B => ("aput", F23x),
        0x4C => ("aput-wide", F23x),
        0x4D => ("aput-object", F23x),
        0x4E => ("aput-boolean", F23x),
        0x4F => ("aput-byte", F23x),
        0x50 => ("aput-char", F23x),
        0x51 => ("aput-short", F23x),
        0x52 => ("iget", F22c(Field)),
        0x53 => ("iget-wide", F22c(Field)),
        0x54 => ("iget-object", F22c(Field)),
        0x55 => ("iget-boolean", F22c(Field)),
        0x56 => ("iget-byte", F22c(Field)),
        0x57 => ("iget-char", F22c(Field)),
        0x58 => ("iget-short", F22c(Field)),
        0x59 => ("iput", F22c(Field)),
        0x5A => ("iput-wide", F22c(Field)),
        0x5B => ("iput-object", F22c(Field)),
        0x5C => ("iput-boolean", F22c(Field)),
        0x5D => ("iput-byte", F22c(Field)),
        0x5E => ("iput-char", F22c(Field)),
        0x5F => ("iput-short", F22c(Field)),
        0x60 => ("sget", F21c(Field)),
        0x61 => ("sget-wide", F21c(Field)),
        0x62 => ("sget-object", F21c(Field)),
        0x63 => ("sget-boolean", F21c(Field)),
        0x64 => ("sget-byte", F21c(Field)),
        0x65 => ("sget-char", F21c(Field)),
        0x66 => ("sget-short", F21c(Field)),
        0x67 => ("sput", F21c(Field)),
        0x68 => ("sput-wide", F21c(Field)),
        0x69 => ("sput-object", F21c(Field)),
        0x6A => ("sput-boolean", F21c(Field)),
        0x6B => ("sput-byte", F21c(Field)),
        0x6C => ("sput-char", F21c(Field)),
        0x6D => ("sput-short", F21c(Field)),
        0x6E => ("invoke-virtual", F35c(Method)),
        0x6F => ("invoke-super", F35c(Method)),
        0x70 => ("invoke-direct", F35c(Method)),
        0x71 => ("invoke-static", F35c(Method)),
        0x72 => ("invoke-interface", F35c(Method)),
        0x74 => ("invoke-virtual/range", F3rc(Method)),
        0x75 => ("invoke-super/range", F3rc(Method)),
        0x76 => ("invoke-direct/range", F3rc(Method)),
        0x77 => ("invoke-static/range", F3rc(Method)),
        0x78 => ("invoke-interface/range", F3rc(Method)),
        0x7B => ("neg-int", F12x),
        0x7C => ("not-int", F12x),
        0x7D => ("neg-long", F12x),
        0x7E => ("not-long", F12x),
        0x7F => ("neg-float", F12x),
        0x80 => ("neg-double", F12x),
        0x81 => ("int-to-long", F12x),
        0x82 => ("int-to-float", F12x),
        0x83 => ("int-to-double", F12x),
        0x84 => ("long-to-int", F12x),
        0x85 => ("long-to-float", F12x),
        0x86 => ("long-to-double", F12x),
        0x87 => ("float-to-int", F12x),
        0x88 => ("float-to-long", F12x),
        0x89 => ("float-to-double", F12x),
        0x8A => ("double-to-int", F12x),
        0x8B => ("double-to-long", F12x),
        0x8C => ("double-to-float", F12x),
        0x8D => ("int-to-byte", F12x),
        0x8E => ("int-to-char", F12x),
        0x8F => ("int-to-short", F12x),
        0x90 => ("add-int", F23x),
        0x91 => ("sub-int", F23x),
        0x92 => ("mul-int", F23x),
        0x93 => ("div-int", F23x),
        0x94 => ("rem-int", F23x),
        0x95 => ("and-int", F23x),
        0x96 => ("or-int", F23x),
        0x97 => ("xor-int", F23x),
        0x98 => ("shl-int", F23x),
        0x99 => ("shr-int", F23x),
        0x9A => ("ushr-int", F23x),
        0x9B => ("add-long", F23x),
        0x9C => ("sub-long", F23x),
        0x9D => ("mul-long", F23x),
        0x9E => ("div-long", F23x),
        0x9F => ("rem-long", F23x),
        0xA0 => ("and-long", F23x),
        0xA1 => ("or-long", F23x),
        0xA2 => ("xor-long", F23x),
        0xA3 => ("shl-long", F23x),
        0xA4 => ("shr-long", F23x),
        0xA5 => ("ushr-long", F23x),
        0xA6 => ("add-float", F23x),
        0xA7 => ("sub-float", F23x),
        0xA8 => ("mul-float", F23x),
        0xA9 => ("div-float", F23x),
        0xAA => ("rem-float", F23x),
        0xAB => ("add-double", F23x),
        0xAC => ("sub-double", F23x),
        0xAD => ("mul-double", F23x),
        0xAE => ("div-double", F23x),
        0xAF => ("rem-double", F23x),
        0xB0 => ("add-int/2addr", F12x),
        0xB1 => ("sub-int/2addr", F12x),
        0xB2 => ("mul-int/2addr", F12x),
        0xB3 => ("div-int/2addr", F12x),
        0xB4 => ("rem-int/2addr", F12x),
        0xB5 => ("and-int/2addr", F12x),
        0xB6 => ("or-int/2addr", F12x),
        0xB7 => ("xor-int/2addr", F12x),
        0xB8 => ("shl-int/2addr", F12x),
        0xB9 => ("shr-int/2addr", F12x),
        0xBA => ("ushr-int/2addr", F12x),
        0xBB => ("add-long/2addr", F12x),
        0xBC => ("sub-long/2addr", F12x),
        0xBD => ("mul-long/2addr", F12x),
        0xBE => ("div-long/2addr", F12x),
        0xBF => ("rem-long/2addr", F12x),
        0xC0 => ("and-long/2addr", F12x),
        0xC1 => ("or-long/2addr", F12x),
        0xC2 => ("xor-long/2addr", F12x),
        0xC3 => ("shl-long/2addr", F12x),
        0xC4 => ("shr-long/2addr", F12x),
        0xC5 => ("ushr-long/2addr", F12x),
        0xC6 => ("add-float/2addr", F12x),
        0xC7 => ("sub-float/2addr", F12x),
        0xC8 => ("mul-float/2addr", F12x),
        0xC9 => ("div-float/2addr", F12x),
        0xCA => ("rem-float/2addr", F12x),
        0xCB => ("add-double/2addr", F12x),
        0xCC => ("sub-double/2addr", F12x),
        0xCD => ("mul-double/2addr", F12x),
        0xCE => ("div-double/2addr", F12x),
        0xCF => ("rem-double/2addr", F12x),
        0xD0 => ("add-int/lit16", F22s),
        0xD1 => ("rsub-int", F22s),
        0xD2 => ("mul-int/lit16", F22s),
        0xD3 => ("div-int/lit16", F22s),
        0xD4 => ("rem-int/lit16", F22s),
        0xD5 => ("and-int/lit16", F22s),
        0xD6 => ("or-int/lit16", F22s),
        0xD7 => ("xor-int/lit16", F22s),
        0xD8 => ("add-int/lit8", F22b),
        0xD9 => ("rsub-int/lit8", F22b),
        0xDA => ("mul-int/lit8", F22b),
        0xDB => ("div-int/lit8", F22b),
        0xDC => ("rem-int/lit8", F22b),
        0xDD => ("and-int/lit8", F22b),
        0xDE => ("or-int/lit8", F22b),
        0xDF => ("xor-int/lit8", F22b),
        0xE0 => ("shl-int/lit8", F22b),
        0xE1 => ("shr-int/lit8", F22b),
        0xE2 => ("ushr-int/lit8", F22b),
        // ODEX quickened opcodes
        0xE3 => ("iget-quick", QuickField),
        0xE4 => ("iget-wide-quick", QuickField),
        0xE5 => ("iget-object-quick", QuickField),
        0xE6 => ("iput-quick", QuickField),
        0xE7 => ("iput-wide-quick", QuickField),
        0xE8 => ("iput-object-quick", QuickField),
        0xE9 => ("invoke-virtual-quick", QuickInvoke(false)),
        0xEA => ("invoke-virtual-quick/range", QuickInvoke(true)),
        0xEB => ("iput-boolean-quick", QuickField),
        0xEC => ("iput-byte-quick", QuickField),
        0xED => ("iput-char-quick", QuickField),
        0xEE => ("iput-short-quick", QuickField),
        0xEF => ("iget-boolean-quick", QuickField),
        0xF0 => ("iget-byte-quick", QuickField),
        0xF1 => ("iget-char-quick", QuickField),
        0xF2 => ("iget-short-quick", QuickField),
        0xFA => ("invoke-polymorphic", F45cc),
        0xFB => ("invoke-polymorphic/range", F4rcc),
        0xFC => ("invoke-custom", F35c(CallSite)),
        0xFD => ("invoke-custom/range", F3rc(CallSite)),
        0xFE => ("const-method-handle", F21c(Method)),
        0xFF => ("const-method-type", F21c(Proto)),
        _ => ("nop", F10x),
    }
}
