#![forbid(unsafe_code)]
//! Pure-Rust Objective-C stack/heap block (`_NSConcreteStackBlock`) and `__block` (`Block_byref`)
//! capture reconstruction across decoded Mach-O functions.

use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Instruction, immediate};
use zeus_core::arch::{Architecture, Layout};
use zeus_formats::metadata::{
    ObjcBlockCapture, ObjcBlockInfo, objc_blocks::synthesize_default_captures,
    parse_objc_block_descriptor_slice,
};

#[derive(Clone, Debug, PartialEq, Eq)]
enum RegVal {
    Addr(u64),
    Const(u64),
    StackPtr(String, i64),
    OuterCapture(u64),
}

#[derive(Clone, Debug)]
struct StoreEntry {
    width: u64,
    val: RegVal,
    insn_addr: u64,
}

fn canonical_reg(raw: &str) -> Option<String> {
    let t = raw.trim().to_ascii_lowercase();
    if t.is_empty() {
        return None;
    }
    if t == "xzr" || t == "wzr" {
        return Some("xzr".into());
    }
    if t == "sp" || t == "wsp" {
        return Some("sp".into());
    }
    if t == "fp" {
        return Some("x29".into());
    }
    if t == "lr" {
        return Some("x30".into());
    }
    if let Some(rest) = t.strip_prefix('w')
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return Some(format!("x{rest}"));
    }
    if let Some(rest) = t.strip_prefix('x')
        && rest.chars().all(|c| c.is_ascii_digit())
    {
        return Some(t);
    }
    if matches!(
        t.as_str(),
        "rsp"
            | "rbp"
            | "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
    ) {
        return Some(t);
    }
    if let Some(rest) = t.strip_prefix('e')
        && matches!(rest, "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp")
    {
        return Some(format!("r{rest}"));
    }
    None
}

fn reg_store_width(raw: &str) -> u64 {
    let t = raw.trim().to_ascii_lowercase();
    if t.starts_with('w') || t.starts_with('e') {
        4
    } else {
        8
    }
}

fn parse_signed_imm(raw: &str) -> Option<i64> {
    let t = raw.trim().trim_start_matches('#');
    if let Some(neg) = t.strip_prefix('-') {
        let mag = immediate(neg)? as i64;
        Some(-mag)
    } else {
        immediate(t).map(|v| v as i64)
    }
}

fn parse_mem_operand(raw: &str) -> Option<(String, i64)> {
    let inner = raw
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']')
        .trim();
    if let Some((base, off_str)) = inner.split_once(',') {
        let base_reg = canonical_reg(base)?;
        let off = parse_signed_imm(off_str).unwrap_or(0);
        Some((base_reg, off))
    } else if let Some((base, off_str)) = inner.split_once('+') {
        let base_reg = canonical_reg(base)?;
        let off = parse_signed_imm(off_str)?;
        Some((base_reg, off))
    } else if let Some((base, off_str)) = inner.split_once('-') {
        let base_reg = canonical_reg(base)?;
        let off = parse_signed_imm(off_str)?;
        Some((base_reg, -off))
    } else {
        let base_reg = canonical_reg(inner)?;
        Some((base_reg, 0))
    }
}

/// Scan instructions of a single decoded function `fn_start..fn_end` for stack-allocated
/// Objective-C blocks (`_NSConcreteStackBlock` / `Block_literal_1`) and `__block` forwarding
/// structs (`Block_byref`), returning newly discovered `ObjcBlockInfo` entries.
pub(crate) fn scan_function_stack_blocks(
    bytes: &[u8],
    layout: &Layout,
    insns: &[Instruction],
    fn_start: u64,
    is_block_invoke_fn: bool,
    outer_byref_capture_offsets: &BTreeSet<u64>,
) -> Vec<ObjcBlockInfo> {
    if layout.format != "Mach-O" || layout.bits != 64 || insns.is_empty() {
        return Vec::new();
    }
    let is_arm64 = layout.architecture == Architecture::Arm64;
    let is_x64 = layout.architecture == Architecture::X86_64;
    if !is_arm64 && !is_x64 {
        return Vec::new();
    }

    let mut regs: BTreeMap<String, RegVal> = BTreeMap::new();
    let mut stores: BTreeMap<(String, i64), StoreEntry> = BTreeMap::new();
    if is_arm64 {
        regs.insert("sp".into(), RegVal::StackPtr("sp".into(), 0));
        regs.insert("x29".into(), RegVal::StackPtr("x29".into(), 0));
    } else {
        regs.insert("rsp".into(), RegVal::StackPtr("rsp".into(), 0));
        regs.insert("rbp".into(), RegVal::StackPtr("rbp".into(), 0));
    }

    for insn in insns {
        let mn = insn.mnemonic.as_str();
        if is_arm64 {
            // Reset caller-clobbered scratch regs conservatively on calls except x0..x7? Actually reset x0..x18.
            if insn.flow == zeus_arch::decode::Flow::Call {
                for r in 0..=18 {
                    regs.remove(&format!("x{r}"));
                }
                continue;
            }
            let parts: Vec<&str> = insn.operands.split(',').map(str::trim).collect();
            match mn {
                "adrp" | "adr" => {
                    if let (Some(dst), Some(target)) = (
                        parts.first().and_then(|s| canonical_reg(s)),
                        insn.data_target,
                    ) {
                        regs.insert(dst, RegVal::Addr(target));
                    }
                }
                "add" | "sub" => {
                    if parts.len() >= 3
                        && let (Some(dst), Some(src)) =
                            (canonical_reg(parts[0]), canonical_reg(parts[1]))
                    {
                        // Ignore frame setup `sub sp, sp, #...` or `add x29, sp, #...`?
                        // Wait: keep `add dst, sp, #imm` and `sub dst, x29, #imm`!
                        if dst == "sp" || dst == "x29" {
                            continue;
                        }
                        if let Some(imm) = parse_signed_imm(parts[2]) {
                            let signed_delta = if mn == "sub" { -imm } else { imm };
                            match regs.get(&src).cloned() {
                                Some(RegVal::Addr(base)) if mn == "add" => {
                                    if let Some(res) = base.checked_add_signed(signed_delta) {
                                        regs.insert(dst, RegVal::Addr(res));
                                    }
                                }
                                Some(RegVal::StackPtr(sbase, soff)) => {
                                    regs.insert(dst, RegVal::StackPtr(sbase, soff + signed_delta));
                                }
                                _ => {
                                    regs.remove(&dst);
                                }
                            }
                        } else {
                            regs.remove(&dst);
                        }
                    }
                }
                "mov" | "movz" => {
                    if parts.len() >= 2
                        && let Some(dst) = canonical_reg(parts[0])
                    {
                        if dst == "sp" || dst == "x29" {
                            continue;
                        }
                        if let Some(imm) = parse_signed_imm(parts[1]) {
                            let shift = parts
                                .get(2)
                                .and_then(|s| s.strip_prefix("lsl"))
                                .and_then(parse_signed_imm)
                                .unwrap_or(0)
                                .clamp(0, 48) as u32;
                            regs.insert(dst, RegVal::Const((imm as u64) << shift));
                        } else if let Some(src) = canonical_reg(parts[1]) {
                            if src == "xzr" {
                                regs.insert(dst, RegVal::Const(0));
                            } else if let Some(v) = regs.get(&src).cloned() {
                                regs.insert(dst, v);
                            } else {
                                regs.remove(&dst);
                            }
                        } else {
                            regs.remove(&dst);
                        }
                    }
                }
                "movk" => {
                    if parts.len() >= 2
                        && let Some(dst) = canonical_reg(parts[0])
                        && let Some(imm) = parse_signed_imm(parts[1])
                    {
                        let shift = parts
                            .get(2)
                            .and_then(|s| s.strip_prefix("lsl"))
                            .and_then(parse_signed_imm)
                            .unwrap_or(0)
                            .clamp(0, 48) as u32;
                        let cur = match regs.get(&dst) {
                            Some(RegVal::Const(v)) => *v,
                            _ => 0,
                        };
                        let mask = !(0xFFFF_u64 << shift);
                        let next = (cur & mask) | (((imm as u64) & 0xFFFF) << shift);
                        regs.insert(dst, RegVal::Const(next));
                    }
                }
                "ldr" | "ldur" => {
                    if let Some(dst) = parts.first().and_then(|s| canonical_reg(s)) {
                        if let Some(target) = insn.data_target {
                            regs.insert(dst, RegVal::Addr(target));
                        } else if parts.len() >= 2 {
                            let mem_part = parts[1..].join(",");
                            if let Some((base, off)) = parse_mem_operand(&mem_part) {
                                if is_block_invoke_fn && base == "x0" && off >= 32 {
                                    regs.insert(dst, RegVal::OuterCapture(off as u64));
                                } else if let Some(RegVal::StackPtr(sb, so)) = regs.get(&base) {
                                    if let Some(st) = stores.get(&(sb.clone(), so + off)) {
                                        regs.insert(dst, st.val.clone());
                                    } else {
                                        regs.remove(&dst);
                                    }
                                } else if let Some(st) = stores.get(&(base, off)) {
                                    regs.insert(dst, st.val.clone());
                                } else {
                                    regs.remove(&dst);
                                }
                            } else {
                                regs.remove(&dst);
                            }
                        }
                    }
                }
                "str" | "stur" => {
                    if parts.len() >= 2
                        && let Some(src_raw) = parts.first()
                        && let Some(src) = canonical_reg(src_raw)
                    {
                        let width = reg_store_width(src_raw);
                        let mem_part = parts[1..].join(",");
                        if let Some((base, off)) = parse_mem_operand(&mem_part) {
                            let target_slot =
                                if let Some(RegVal::StackPtr(sb, so)) = regs.get(&base) {
                                    Some((sb.clone(), so + off))
                                } else if base == "sp" || base == "x29" {
                                    Some((base, off))
                                } else {
                                    None
                                };
                            if let Some(slot) = target_slot {
                                let val = if src == "xzr" {
                                    Some(RegVal::Const(0))
                                } else {
                                    regs.get(&src).cloned()
                                };
                                if let Some(v) = val {
                                    stores.insert(
                                        slot,
                                        StoreEntry {
                                            width,
                                            val: v,
                                            insn_addr: insn.address,
                                        },
                                    );
                                }
                            }
                        }
                    }
                }
                "stp" => {
                    if parts.len() >= 3
                        && let (Some(r1), Some(r2)) =
                            (canonical_reg(parts[0]), canonical_reg(parts[1]))
                    {
                        let w1 = reg_store_width(parts[0]);
                        let mem_part = parts[2..].join(",");
                        if let Some((base, off)) = parse_mem_operand(&mem_part) {
                            let target_base =
                                if let Some(RegVal::StackPtr(sb, so)) = regs.get(&base) {
                                    Some((sb.clone(), so + off))
                                } else if base == "sp" || base == "x29" {
                                    Some((base, off))
                                } else {
                                    None
                                };
                            if let Some((sb, base_off)) = target_base {
                                for (idx, r) in [r1, r2].into_iter().enumerate() {
                                    let val = if r == "xzr" {
                                        Some(RegVal::Const(0))
                                    } else {
                                        regs.get(&r).cloned()
                                    };
                                    if let Some(v) = val {
                                        stores.insert(
                                            (sb.clone(), base_off + (idx as i64) * (w1 as i64)),
                                            StoreEntry {
                                                width: w1,
                                                val: v,
                                                insn_addr: insn.address,
                                            },
                                        );
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        } else if is_x64 {
            let parts: Vec<&str> = insn.operands.split(',').map(str::trim).collect();
            if mn == "lea" && parts.len() == 2 {
                if let Some(dst) = canonical_reg(parts[0]) {
                    if let Some(target) = insn.data_target {
                        regs.insert(dst, RegVal::Addr(target));
                    } else if let Some((base, off)) = parse_mem_operand(parts[1])
                        && let Some(RegVal::StackPtr(sb, so)) = regs.get(&base)
                    {
                        regs.insert(dst, RegVal::StackPtr(sb.clone(), so + off));
                    }
                }
            } else if mn == "mov" && parts.len() == 2 {
                if let Some((base, off)) = parse_mem_operand(parts[0])
                    && (base == "rsp" || base == "rbp")
                {
                    let val = if let Some(imm) = parse_signed_imm(parts[1]) {
                        Some(RegVal::Const(imm as u64))
                    } else if let Some(src) = canonical_reg(parts[1]) {
                        regs.get(&src).cloned()
                    } else {
                        None
                    };
                    if let Some(v) = val {
                        stores.insert(
                            (base, off),
                            StoreEntry {
                                width: 8,
                                val: v,
                                insn_addr: insn.address,
                            },
                        );
                    }
                } else if let Some(dst) = canonical_reg(parts[0]) {
                    if let Some(target) = insn.data_target {
                        regs.insert(dst, RegVal::Addr(target));
                    } else if let Some(imm) = parse_signed_imm(parts[1]) {
                        regs.insert(dst, RegVal::Const(imm as u64));
                    } else if let Some(src) = canonical_reg(parts[1]) {
                        if let Some(v) = regs.get(&src).cloned() {
                            regs.insert(dst, v);
                        } else {
                            regs.remove(&dst);
                        }
                    }
                }
            }
        }
    }

    // 1. Identify stack `Block_byref` regions (`byref.forwarding == &byref` at +0x08)
    let mut byref_bases: BTreeSet<(String, i64)> = BTreeSet::new();
    for ((base, off), entry) in &stores {
        if let RegVal::StackPtr(pb, po) = &entry.val
            && pb == base
            && *po == off - 8
        {
            byref_bases.insert((base.clone(), off - 8));
        }
    }

    // 2. Identify `Block_literal_1` stack regions:
    //    slot +16 holds executable `invoke_va`, slot +24 holds valid `Block_descriptor_1` `desc_va`.
    let mut found = Vec::new();
    let mut seen_blocks: BTreeSet<(u64, u64)> = BTreeSet::new();
    for ((base, off_16), inv_entry) in &stores {
        let RegVal::Addr(invoke_va) = inv_entry.val else {
            continue;
        };
        if !layout.section(invoke_va).is_some_and(|s| s.executable) {
            continue;
        }
        let blk_off = *off_16 - 16;
        let Some(desc_entry) = stores.get(&(base.clone(), blk_off + 24)) else {
            continue;
        };
        let RegVal::Addr(desc_va) = desc_entry.val else {
            continue;
        };
        if !seen_blocks.insert((invoke_va, desc_va)) {
            continue;
        }
        let flags_hint = stores
            .get(&(base.clone(), blk_off + 8))
            .and_then(|e| match e.val {
                RegVal::Const(v) => Some((v & 0xFFFF_FFFF) as u32),
                _ => None,
            })
            .or(Some(0));
        let Some(desc) = parse_objc_block_descriptor_slice(bytes, layout, desc_va, flags_hint)
        else {
            continue;
        };

        let flags = flags_hint.unwrap_or(0);
        let mut captures = synthesize_default_captures(desc.size, 8);
        // Refine captures using actual stores into `[blk_off + 32 .. blk_off + desc.size]`
        let mut custom_captures = Vec::new();
        let mut cap_idx = 0usize;
        for cap_off in (32..desc.size).step_by(4) {
            if let Some(st) = stores.get(&(base.clone(), blk_off + cap_off as i64)) {
                let is_byref = match &st.val {
                    RegVal::StackPtr(sb, so) => byref_bases.contains(&(sb.clone(), *so)),
                    RegVal::OuterCapture(outer_off) => {
                        outer_byref_capture_offsets.contains(outer_off)
                    }
                    _ => false,
                };
                let (name, c_type) = if is_byref {
                    (format!("byref_{cap_idx}"), "BlockByref *".to_owned())
                } else {
                    let ty = match (&st.val, st.width) {
                        (RegVal::Addr(_), _) => "void *",
                        (_, 4) => "uint32_t",
                        _ => "uint64_t",
                    };
                    (format!("capture_{cap_idx}"), ty.to_owned())
                };
                custom_captures.push(ObjcBlockCapture {
                    offset: cap_off,
                    size: st.width,
                    name,
                    is_byref,
                    c_type,
                });
                cap_idx += 1;
            }
        }
        if !custom_captures.is_empty() {
            captures = custom_captures;
        }

        let caller_site = stores
            .get(&(base.clone(), blk_off))
            .map(|e| e.insn_addr)
            .unwrap_or(inv_entry.insn_addr);
        found.push(ObjcBlockInfo {
            literal_address: caller_site,
            descriptor_address: desc_va,
            invoke_address: Some(invoke_va),
            size: desc.size,
            kind: if is_block_invoke_fn {
                "nested_stack_block".into()
            } else {
                "stack_block".into()
            },
            flags,
            copy_helper: desc.copy_helper,
            dispose_helper: desc.dispose_helper,
            signature: desc.signature,
            caller_function: Some(fn_start),
            caller_site: Some(caller_site),
            captures,
        });
    }
    found
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_arch::decode::Flow;
    use zeus_core::arch::{Endian, Section};

    #[test]
    fn recovers_stack_block_and_byref_capture_from_arm64_insns() {
        let mut blob = vec![0u8; 0x300];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_1000,
                size: 0x100,
                offset: 0x0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__cstring".into(),
                address: 0x1_0000_2000,
                size: 0x100,
                offset: 0x100,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA_CONST".into(),
                name: "__const".into(),
                address: 0x1_0000_3000,
                size: 0x100,
                offset: 0x200,
                file_size: 0x100,
                executable: false,
                writable: true,
                data: None,
            },
        ];

        blob[0x100..0x109].copy_from_slice(b"q16@?0q8\0");
        // Block_descriptor_1 at 0x1_0000_3020 (file 0x220): reserved=0, size=40, sig=0x1_0000_2000
        blob[0x228..0x230].copy_from_slice(&40_u64.to_le_bytes());
        blob[0x230..0x238].copy_from_slice(&0x1_0000_2000_u64.to_le_bytes());

        let insn = |addr: u64, mn: &str, ops: &str, data_target: Option<u64>| Instruction {
            address: addr,
            size: 4,
            mnemonic: mn.into(),
            operands: ops.into(),
            flow: Flow::Linear,
            target: None,
            data_target,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let insns = vec![
            // byref at sp + 0x40: forwarding = sp + 0x40 at sp + 0x48
            insn(0x1_0000_1000, "add", "x8, sp, #0x40", None),
            insn(0x1_0000_1004, "str", "xzr, [sp, #0x40]", None),
            insn(0x1_0000_1008, "str", "x8, [sp, #0x48]", None),
            // stack block at sp + 0x10: flags = 0x40000000, invoke = 0x1_0000_1080, desc = 0x1_0000_3020
            insn(0x1_0000_100C, "movz", "x9, #0x4000, lsl #16", None),
            insn(0x1_0000_1010, "str", "w9, [sp, #0x18]", None),
            insn(
                0x1_0000_1014,
                "adr",
                "x10, #0x100001080",
                Some(0x1_0000_1080),
            ),
            insn(0x1_0000_1018, "str", "x10, [sp, #0x20]", None),
            insn(
                0x1_0000_101C,
                "adr",
                "x11, #0x100003020",
                Some(0x1_0000_3020),
            ),
            insn(0x1_0000_1020, "str", "x11, [sp, #0x28]", None),
            insn(0x1_0000_1024, "str", "x8, [sp, #0x30]", None),
        ];
        let found = scan_function_stack_blocks(
            &blob,
            &layout,
            &insns,
            0x1_0000_1000,
            false,
            &BTreeSet::new(),
        );
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].kind, "stack_block");
        assert_eq!(found[0].invoke_address, Some(0x1_0000_1080));
        assert_eq!(found[0].signature.as_deref(), Some("q16@?0q8"));
        assert_eq!(found[0].captures.len(), 1);
        assert!(found[0].captures[0].is_byref);
        assert_eq!(found[0].captures[0].offset, 32);
    }
}
