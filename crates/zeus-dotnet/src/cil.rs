//! Complete ECMA-335 CIL bytecode disassembler and CFG builder.

use crate::pe_cli::{CliAssemblyInfo, EhClause, le16, le32, le64};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum CilOperand {
    None,
    Int(i64),
    Float(String),
    Var(u16),
    Branch(u32),
    Switch(Vec<u32>),
    Token(u32),
    UserString(u32),
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CilInsn {
    pub offset: u32,
    pub size: usize,
    pub opcode: u16,
    pub mnemonic: String,
    pub operand: CilOperand,
    pub targets: Vec<u32>,
    pub is_branch: bool,
    pub is_unconditional: bool,
    pub is_return: bool,
    pub is_throw: bool,
    pub text: String,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CilBlock {
    pub id: usize,
    pub start_offset: u32,
    pub end_offset: u32,
    pub insns: Vec<CilInsn>,
    pub successors: Vec<usize>,
    pub predecessors: Vec<usize>,
}

#[derive(Clone, Debug)]
pub struct CilCfg {
    pub blocks: Vec<CilBlock>,
    pub eh_clauses: Vec<EhClause>,
}

#[derive(Clone, Copy)]
enum OpFmt {
    None,
    I8,
    I32,
    I64,
    R32,
    R64,
    Var8,
    Var16,
    Br8,
    Br32,
    Token,
    StringTok,
    Switch,
}

pub fn disassemble_cil(cli: &CliAssemblyInfo, code: &[u8]) -> Vec<CilInsn> {
    let mut out = Vec::new();
    let mut pc = 0usize;
    while pc < code.len() {
        let b0 = code[pc];
        let (opcode, mnemonic, fmt, hdr_len) = if b0 == 0xFE {
            let Some(&b1) = code.get(pc + 1) else {
                break;
            };
            let (m, f) = two_byte_spec(b1);
            (0xFE00u16 | u16::from(b1), m, f, 2usize)
        } else {
            let (m, f) = one_byte_spec(b0);
            (u16::from(b0), m, f, 1usize)
        };
        let op_off = pc + hdr_len;
        let mut size = hdr_len;
        let mut targets = Vec::new();
        let operand = match fmt {
            OpFmt::None => CilOperand::None,
            OpFmt::I8 => {
                let v = code.get(op_off).copied().unwrap_or(0) as i8;
                size += 1;
                CilOperand::Int(i64::from(v))
            }
            OpFmt::I32 => {
                let v = le32(code, op_off).unwrap_or(0) as i32;
                size += 4;
                CilOperand::Int(i64::from(v))
            }
            OpFmt::I64 => {
                let v = le64(code, op_off).unwrap_or(0) as i64;
                size += 8;
                CilOperand::Int(v)
            }
            OpFmt::R32 => {
                let v = f32::from_bits(le32(code, op_off).unwrap_or(0));
                size += 4;
                CilOperand::Float(format!("{v}"))
            }
            OpFmt::R64 => {
                let v = f64::from_bits(le64(code, op_off).unwrap_or(0));
                size += 8;
                CilOperand::Float(format!("{v}"))
            }
            OpFmt::Var8 => {
                let v = u16::from(code.get(op_off).copied().unwrap_or(0));
                size += 1;
                CilOperand::Var(v)
            }
            OpFmt::Var16 => {
                let v = le16(code, op_off).unwrap_or(0);
                size += 2;
                CilOperand::Var(v)
            }
            OpFmt::Br8 => {
                let rel = code.get(op_off).copied().unwrap_or(0) as i8;
                size += 1;
                let target = (pc + size).wrapping_add_signed(rel as isize) as u32;
                targets.push(target);
                CilOperand::Branch(target)
            }
            OpFmt::Br32 => {
                let rel = le32(code, op_off).unwrap_or(0) as i32;
                size += 4;
                let target = (pc + size).wrapping_add_signed(rel as isize) as u32;
                targets.push(target);
                CilOperand::Branch(target)
            }
            OpFmt::Token => {
                let tok = le32(code, op_off).unwrap_or(0);
                size += 4;
                CilOperand::Token(tok)
            }
            OpFmt::StringTok => {
                let tok = le32(code, op_off).unwrap_or(0);
                size += 4;
                CilOperand::UserString(tok)
            }
            OpFmt::Switch => {
                let avail = code.len().saturating_sub(op_off + 4) / 4;
                let count = (le32(code, op_off).unwrap_or(0) as usize)
                    .min(avail)
                    .min(4096);
                size += 4 + count * 4;
                let base = pc + size;
                let mut sw_targets = Vec::with_capacity(count);
                for i in 0..count {
                    let rel = le32(code, op_off + 4 + i * 4).unwrap_or(0) as i32;
                    let tgt = base.wrapping_add_signed(rel as isize) as u32;
                    sw_targets.push(tgt);
                }
                targets.extend(&sw_targets);
                CilOperand::Switch(sw_targets)
            }
        };
        let is_return = opcode == 0x2A;
        let is_throw = matches!(opcode, 0x7A | 0xFE1A);
        let is_unconditional = matches!(opcode, 0x2B | 0x38 | 0xDD | 0xDE);
        let is_branch = !targets.is_empty() && !matches!(opcode, 0xDD | 0xDE);
        let text = format_cil_operand(cli, mnemonic, &operand);
        out.push(CilInsn {
            offset: pc as u32,
            size,
            opcode,
            mnemonic: mnemonic.to_owned(),
            operand,
            targets,
            is_branch,
            is_unconditional,
            is_return,
            is_throw,
            text,
        });
        pc += size.max(1);
    }
    out
}

pub fn format_ilasm(cli: &CliAssemblyInfo, code: &[u8]) -> Vec<String> {
    disassemble_cil(cli, code)
        .into_iter()
        .map(|i| format!("    IL_{:04X}: {}", i.offset, i.text))
        .collect()
}

pub fn build_cil_cfg(cli: &CliAssemblyInfo, code: &[u8], eh_clauses: &[EhClause]) -> CilCfg {
    let insns = disassemble_cil(cli, code);
    if insns.is_empty() {
        return CilCfg {
            blocks: Vec::new(),
            eh_clauses: eh_clauses.to_vec(),
        };
    }
    let mut leaders = BTreeSet::new();
    leaders.insert(insns[0].offset);
    for (idx, insn) in insns.iter().enumerate() {
        if insn.is_branch || insn.is_return || insn.is_throw || matches!(insn.opcode, 0xDD | 0xDE) {
            for &t in &insn.targets {
                leaders.insert(t);
            }
            if let Some(next) = insns.get(idx + 1) {
                leaders.insert(next.offset);
            }
        }
    }
    for eh in eh_clauses {
        leaders.insert(eh.try_offset);
        leaders.insert(eh.try_offset + eh.try_length);
        leaders.insert(eh.handler_offset);
        leaders.insert(eh.handler_offset + eh.handler_length);
    }

    let off_to_idx: BTreeMap<u32, usize> = insns
        .iter()
        .enumerate()
        .map(|(i, insn)| (insn.offset, i))
        .collect();
    let leader_list: Vec<u32> = leaders
        .into_iter()
        .filter(|o| off_to_idx.contains_key(o))
        .collect();
    let off_to_blk: BTreeMap<u32, usize> = leader_list
        .iter()
        .enumerate()
        .map(|(i, &o)| (o, i))
        .collect();

    let mut blocks = Vec::with_capacity(leader_list.len());
    for (b_idx, &start_off) in leader_list.iter().enumerate() {
        let start_i = off_to_idx[&start_off];
        let next_off = leader_list.get(b_idx + 1).copied().unwrap_or(u32::MAX);
        let mut body = Vec::new();
        for insn in &insns[start_i..] {
            if insn.offset >= next_off {
                break;
            }
            body.push(insn.clone());
        }
        let end_off = body.last().map_or(start_off, |i| i.offset + i.size as u32);
        blocks.push(CilBlock {
            id: b_idx,
            start_offset: start_off,
            end_offset: end_off,
            insns: body,
            successors: Vec::new(),
            predecessors: Vec::new(),
        });
    }

    let n = blocks.len();
    for (b_idx, blk) in blocks.iter_mut().enumerate() {
        let mut succs = Vec::new();
        if let Some(last) = blk.insns.last() {
            if last.is_return || last.is_throw {
                // terminal
            } else if matches!(last.opcode, 0xDD | 0xDE) {
                for &t in &last.targets {
                    if let Some(&tb) = off_to_blk.get(&t) {
                        succs.push(tb);
                    }
                }
            } else if last.is_branch {
                for &t in &last.targets {
                    if let Some(&tb) = off_to_blk.get(&t)
                        && !succs.contains(&tb)
                    {
                        succs.push(tb);
                    }
                }
                if !last.is_unconditional && b_idx + 1 < n && !succs.contains(&(b_idx + 1)) {
                    succs.push(b_idx + 1);
                }
            } else if b_idx + 1 < n {
                succs.push(b_idx + 1);
            }
        }
        blk.successors = succs;
    }
    for b_idx in 0..n {
        let succs = blocks[b_idx].successors.clone();
        for s in succs {
            if !blocks[s].predecessors.contains(&b_idx) {
                blocks[s].predecessors.push(b_idx);
            }
        }
    }

    CilCfg {
        blocks,
        eh_clauses: eh_clauses.to_vec(),
    }
}

pub(crate) fn resolve_token_label(cli: &CliAssemblyInfo, tok: u32) -> String {
    match tok >> 24 {
        0x01 => cli
            .type_refs
            .get(&tok)
            .cloned()
            .unwrap_or_else(|| format!("TypeRef_0x{tok:X}")),
        0x02 => cli
            .types
            .iter()
            .find(|t| t.token == tok)
            .map(|t| t.full_name.clone())
            .unwrap_or_else(|| format!("TypeDef_0x{tok:X}")),
        0x04 => {
            for td in &cli.types {
                if let Some(f) = td.fields.iter().find(|f| f.token == tok) {
                    return format!("{}::{}", td.full_name, f.name);
                }
            }
            format!("Field_0x{tok:X}")
        }
        0x06 => {
            for td in &cli.types {
                if let Some(m) = td.methods.iter().find(|m| m.token == tok) {
                    return format!("{}::{}", td.full_name, m.name);
                }
            }
            format!("Method_0x{tok:X}")
        }
        0x0A => cli
            .member_refs
            .get(&tok)
            .map(|(o, n, _)| format!("{o}::{n}"))
            .unwrap_or_else(|| format!("MemberRef_0x{tok:X}")),
        0x1B => cli
            .type_specs
            .get(&tok)
            .cloned()
            .unwrap_or_else(|| format!("TypeSpec_0x{tok:X}")),
        0x2B => cli
            .method_specs
            .get(&tok)
            .map(|(o, n, _)| format!("{o}::{n}"))
            .unwrap_or_else(|| format!("MethodSpec_0x{tok:X}")),
        0x70 => cli
            .user_strings
            .get(&tok)
            .map(|s| format!("{s:?}"))
            .unwrap_or_else(|| format!("US_0x{tok:X}")),
        _ => format!("0x{tok:08X}"),
    }
}

fn format_cil_operand(cli: &CliAssemblyInfo, mnemonic: &str, op: &CilOperand) -> String {
    match op {
        CilOperand::None => mnemonic.to_owned(),
        CilOperand::Int(v) => format!("{mnemonic} {v}"),
        CilOperand::Float(f) => format!("{mnemonic} {f}"),
        CilOperand::Var(v) => format!("{mnemonic} {v}"),
        CilOperand::Branch(t) => format!("{mnemonic} IL_{t:04X}"),
        CilOperand::Switch(targets) => {
            let lbls: Vec<String> = targets.iter().map(|t| format!("IL_{t:04X}")).collect();
            format!("{mnemonic} ({})", lbls.join(", "))
        }
        CilOperand::Token(tok) | CilOperand::UserString(tok) => {
            format!("{mnemonic} {}", resolve_token_label(cli, *tok))
        }
    }
}

fn one_byte_spec(op: u8) -> (&'static str, OpFmt) {
    use OpFmt::*;
    match op {
        0x00 => ("nop", None),
        0x01 => ("break", None),
        0x02 => ("ldarg.0", None),
        0x03 => ("ldarg.1", None),
        0x04 => ("ldarg.2", None),
        0x05 => ("ldarg.3", None),
        0x06 => ("ldloc.0", None),
        0x07 => ("ldloc.1", None),
        0x08 => ("ldloc.2", None),
        0x09 => ("ldloc.3", None),
        0x0A => ("stloc.0", None),
        0x0B => ("stloc.1", None),
        0x0C => ("stloc.2", None),
        0x0D => ("stloc.3", None),
        0x0E => ("ldarg.s", Var8),
        0x0F => ("ldarga.s", Var8),
        0x10 => ("starg.s", Var8),
        0x11 => ("ldloc.s", Var8),
        0x12 => ("ldloca.s", Var8),
        0x13 => ("stloc.s", Var8),
        0x14 => ("ldnull", None),
        0x15 => ("ldc.i4.m1", None),
        0x16 => ("ldc.i4.0", None),
        0x17 => ("ldc.i4.1", None),
        0x18 => ("ldc.i4.2", None),
        0x19 => ("ldc.i4.3", None),
        0x1A => ("ldc.i4.4", None),
        0x1B => ("ldc.i4.5", None),
        0x1C => ("ldc.i4.6", None),
        0x1D => ("ldc.i4.7", None),
        0x1E => ("ldc.i4.8", None),
        0x1F => ("ldc.i4.s", I8),
        0x20 => ("ldc.i4", I32),
        0x21 => ("ldc.i8", I64),
        0x22 => ("ldc.r4", R32),
        0x23 => ("ldc.r8", R64),
        0x25 => ("dup", None),
        0x26 => ("pop", None),
        0x27 => ("jmp", Token),
        0x28 => ("call", Token),
        0x29 => ("calli", Token),
        0x2A => ("ret", None),
        0x2B => ("br.s", Br8),
        0x2C => ("brfalse.s", Br8),
        0x2D => ("brtrue.s", Br8),
        0x2E => ("beq.s", Br8),
        0x2F => ("bge.s", Br8),
        0x30 => ("bgt.s", Br8),
        0x31 => ("ble.s", Br8),
        0x32 => ("blt.s", Br8),
        0x33 => ("bne.un.s", Br8),
        0x34 => ("bge.un.s", Br8),
        0x35 => ("bgt.un.s", Br8),
        0x36 => ("ble.un.s", Br8),
        0x37 => ("blt.un.s", Br8),
        0x38 => ("br", Br32),
        0x39 => ("brfalse", Br32),
        0x3A => ("brtrue", Br32),
        0x3B => ("beq", Br32),
        0x3C => ("bge", Br32),
        0x3D => ("bgt", Br32),
        0x3E => ("ble", Br32),
        0x3F => ("blt", Br32),
        0x40 => ("bne.un", Br32),
        0x41 => ("bge.un", Br32),
        0x42 => ("bgt.un", Br32),
        0x43 => ("ble.un", Br32),
        0x44 => ("blt.un", Br32),
        0x45 => ("switch", Switch),
        0x46..=0x51 => ("ldind", None),
        0x52..=0x57 => ("stind", None),
        0x58 => ("add", None),
        0x59 => ("sub", None),
        0x5A => ("mul", None),
        0x5B => ("div", None),
        0x5C => ("div.un", None),
        0x5D => ("rem", None),
        0x5E => ("rem.un", None),
        0x5F => ("and", None),
        0x60 => ("or", None),
        0x61 => ("xor", None),
        0x62 => ("shl", None),
        0x63 => ("shr", None),
        0x64 => ("shr.un", None),
        0x65 => ("neg", None),
        0x66 => ("not", None),
        0x67..=0x6E | 0x70 => ("conv", None),
        0x6F => ("callvirt", Token),
        0x71 => ("ldobj", Token),
        0x72 => ("ldstr", StringTok),
        0x73 => ("newobj", Token),
        0x74 => ("castclass", Token),
        0x75 => ("isinst", Token),
        0x76 => ("conv.r.un", None),
        0x79 => ("unbox", Token),
        0x7A => ("throw", None),
        0x7B => ("ldfld", Token),
        0x7C => ("ldflda", Token),
        0x7D => ("stfld", Token),
        0x7E => ("ldsfld", Token),
        0x7F => ("ldsflda", Token),
        0x80 => ("stsfld", Token),
        0x81 => ("stobj", Token),
        0x82..=0x8B => ("conv.ovf", None),
        0x8C => ("box", Token),
        0x8D => ("newarr", Token),
        0x8E => ("ldlen", None),
        0x8F => ("ldelema", Token),
        0x90..=0x9A => ("ldelem", None),
        0x9B..=0xA2 => ("stelem", None),
        0xA3 => ("ldelem", Token),
        0xA4 => ("stelem", Token),
        0xA5 => ("unbox.any", Token),
        0xB3..=0xBA => ("conv.ovf", None),
        0xC2 => ("refanyval", Token),
        0xC3 => ("ckfinite", None),
        0xC6 => ("mkrefany", Token),
        0xD0 => ("ldtoken", Token),
        0xD1..=0xD5 => ("conv", None),
        0xD6..=0xDA => ("ovf.op", None),
        0xDC => ("endfinally", None),
        0xDD => ("leave", Br32),
        0xDE => ("leave.s", Br8),
        0xDF => ("stind.i", None),
        0xE0 => ("conv.u", None),
        _ => ("nop", None),
    }
}

fn two_byte_spec(op: u8) -> (&'static str, OpFmt) {
    use OpFmt::*;
    match op {
        0x00 => ("arglist", None),
        0x01 => ("ceq", None),
        0x02 => ("cgt", None),
        0x03 => ("cgt.un", None),
        0x04 => ("clt", None),
        0x05 => ("clt.un", None),
        0x06 => ("ldftn", Token),
        0x07 => ("ldvirtftn", Token),
        0x09 => ("ldarg", Var16),
        0x0A => ("ldarga", Var16),
        0x0B => ("starg", Var16),
        0x0C => ("ldloc", Var16),
        0x0D => ("ldloca", Var16),
        0x0E => ("stloc", Var16),
        0x0F => ("localloc", None),
        0x11 => ("endfilter", None),
        0x12 => ("unaligned.", I8),
        0x13 => ("volatile.", None),
        0x14 => ("tail.", None),
        0x15 => ("initobj", Token),
        0x16 => ("constrained.", Token),
        0x17 => ("cpblk", None),
        0x18 => ("initblk", None),
        0x1A => ("rethrow", None),
        0x1C => ("sizeof", Token),
        0x1D => ("refanytype", None),
        0x1E => ("readonly.", None),
        _ => ("prefix", None),
    }
}
