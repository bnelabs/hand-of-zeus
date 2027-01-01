#![forbid(unsafe_code)]
//! Automated string-decryptor discovery, call-site argument recovery, and bounded emulation.

use crate::emu::{
    DEFAULT_STACK_BASE, EmuStopReason, RuntimeCryptoTable, ZirEmulator, abi_arg_reg_for_layout,
    detect_runtime_crypto_tables, emulate_analysis_with_hooks, is_plausible_recovered_string,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::{Analysis, Graph};
use zeus_arch::decode::Decoder;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_ir::lift_blocks;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DecryptStringsConfig {
    pub max_candidates: usize,
    pub max_callsites: usize,
    pub max_steps: u64,
}

impl Default for DecryptStringsConfig {
    fn default() -> Self {
        Self {
            max_candidates: 8,
            max_callsites: 32,
            max_steps: 50_000,
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DecryptedString {
    pub text: String,
    pub call_site: Option<u64>,
    pub decryptor: u64,
    pub buffer_va: u64,
    pub method: String,
    pub steps: u64,
    pub truncated: bool,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DecryptStringsResult {
    pub candidates_scanned: usize,
    pub candidates_tried: usize,
    pub callsites_emulated: usize,
    pub recovered_strings: Vec<DecryptedString>,
    pub runtime_crypto_tables: Vec<RuntimeCryptoTable>,
}

fn is_stub_or_plt(analysis: &Analysis, va: u64) -> bool {
    if let Some(sec) = analysis.layout.section(va) {
        let name = sec.name.to_ascii_lowercase();
        if name.contains("plt") || name.contains("stubs") || name.contains("init") {
            return true;
        }
    }
    false
}

/// Score a function as a likely string decryptor or inline crypto/string-builder routine.
fn score_function(
    analysis: &Analysis,
    func_start: u64,
    func_end: u64,
    fan_in: usize,
) -> (u32, bool) {
    let size = func_end.saturating_sub(func_start);
    if !(8..=0x2000).contains(&size) || is_stub_or_plt(analysis, func_start) {
        return (0, false);
    }
    let rows = analysis.decode_range(func_start, func_end);
    if rows.is_empty() {
        return (0, false);
    }
    let mut has_xor = false;
    let mut has_rot_or_add = false;
    let mut has_loop = false;
    let mut has_byte_op = false;
    let mut has_256 = false;
    for row in rows.iter() {
        let mnem = row.mnemonic.trim().to_ascii_lowercase();
        let ops = row.operands.trim().to_ascii_lowercase();
        if mnem == "xor" || mnem == "eor" {
            // Ignore self-zeroing `xor reg, reg` idioms.
            let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
            if !(parts.len() == 2 && parts[0] == parts[1]) {
                has_xor = true;
            }
        }
        if matches!(
            mnem.as_str(),
            "rol" | "ror" | "add" | "sub" | "shl" | "shr" | "sar" | "lsl" | "lsr" | "asr"
        ) {
            has_rot_or_add = true;
        }
        if matches!(
            mnem.as_str(),
            "movzx" | "movsxd" | "ldrb" | "strb" | "ldrsb"
        ) || ops.contains("byte ptr")
        {
            has_byte_op = true;
        }
        if ops.contains("0x100")
            || ops.contains("0xff")
            || ops.contains("#256")
            || ops.contains("#0xff")
        {
            has_256 = true;
        }
        if matches!(
            row.flow,
            zeus_arch::decode::Flow::Conditional | zeus_arch::decode::Flow::Jump
        ) && let Some(target) = row.target.or_else(|| parse_branch_target_hex(&ops))
            && target >= func_start
            && target < row.address
        {
            has_loop = true;
        }
    }
    let mut score = 0u32;
    if has_xor {
        score += 20;
    }
    if has_rot_or_add {
        score += 10;
    }
    if has_byte_op {
        score += 15;
    }
    if has_loop {
        score += 25;
    }
    if has_256 {
        score += 15;
    }
    if fan_in >= 2 && has_loop && (has_xor || has_rot_or_add) {
        score += (fan_in.min(32) as u32) * 12;
    }
    let is_inline_builder = has_loop && has_byte_op && (has_xor || has_rot_or_add);
    (score, is_inline_builder)
}

fn parse_branch_target_hex(ops: &str) -> Option<u64> {
    let tok = ops.split_whitespace().last()?.trim_matches(',');
    let hex = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("#0x"))?;
    u64::from_str_radix(hex, 16).ok()
}

/// Collect direct call sites targeting each function start across the analyzed binary.
fn collect_call_sites(analysis: &Analysis, max_funcs: usize) -> BTreeMap<u64, Vec<(u64, u64)>> {
    let mut map: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    let fn_starts: BTreeSet<u64> = analysis.functions.iter().map(|f| f.start).collect();
    for func in analysis.functions.iter().take(max_funcs) {
        if func.end <= func.start {
            continue;
        }
        let rows = analysis.decode_range(func.start, func.end);
        for row in rows.iter() {
            if row.flow != zeus_arch::decode::Flow::Call {
                continue;
            }
            if let Some(target) = row
                .target
                .or_else(|| parse_branch_target_hex(&row.operands.to_ascii_lowercase()))
                && fn_starts.contains(&target)
            {
                map.entry(target)
                    .or_default()
                    .push((func.start, row.address));
            }
        }
    }
    map
}

type CallsiteArgs = (BTreeMap<String, u64>, Vec<(u64, Vec<u8>)>);

/// Micro-emulate the straight-line instruction window immediately preceding `call_site`
/// inside `caller_start` to recover concrete argument registers and any stack-seeded buffers.
fn recover_callsite_args(analysis: &Analysis, caller_start: u64, call_site: u64) -> CallsiteArgs {
    let mut out_regs = BTreeMap::new();
    let mut out_mem = Vec::new();
    let Some(caller) = analysis.function(caller_start) else {
        return (out_regs, out_mem);
    };
    let len = caller.end.saturating_sub(caller.start);
    if len == 0 {
        return (out_regs, out_mem);
    }
    let bytes = analysis.bytes_at(caller.start, usize::try_from(len).unwrap_or(0));
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let Ok(mut decoder) = Decoder::new(arch, endian) else {
        return (out_regs, out_mem);
    };
    let mut insns = Vec::new();
    let mut off = 0usize;
    while off < bytes.len() {
        let va = caller.start.wrapping_add(off as u64);
        if va >= call_site {
            break;
        }
        let Some(insn) = decoder.decode_one(&bytes[off..], va) else {
            break;
        };
        if insn.size == 0 {
            break;
        }
        off += usize::from(insn.size);
        insns.push(insn);
    }
    if insns.is_empty() {
        return (out_regs, out_mem);
    }
    // Slice back to the nearest preceding call/branch/return (max 24 instructions) so we
    // evaluate just this call-site's argument setup without side-effects from earlier calls.
    let mut start_idx = insns.len().saturating_sub(24);
    for (i, insn) in insns.iter().enumerate().rev() {
        if i + 1 < insns.len()
            && matches!(
                insn.flow,
                zeus_arch::decode::Flow::Call
                    | zeus_arch::decode::Flow::Jump
                    | zeus_arch::decode::Flow::Return
                    | zeus_arch::decode::Flow::Conditional
            )
        {
            start_idx = (i + 1).max(start_idx);
            break;
        }
    }
    let window = &insns[start_idx..];
    if window.is_empty() {
        return (out_regs, out_mem);
    }
    let Ok(graph) = Graph::from_rows(window, &[], 0, 64) else {
        return (out_regs, out_mem);
    };
    let blocks = graph.native_blocks(window);
    let zir = lift_blocks("callsite_slice", arch, &blocks);
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(arch, endian)
        .with_code_endian(analysis.layout.code_endian())
        .with_address_space(space)
        .with_max_steps(256);
    let caller_sp = DEFAULT_STACK_BASE - 0x4000;
    match arch {
        Architecture::X86_64 => {
            emu.set_reg("rsp", caller_sp);
            emu.set_reg("rbp", caller_sp + 0x100);
        }
        Architecture::X86 => {
            emu.set_reg("esp", caller_sp);
            emu.set_reg("ebp", caller_sp + 0x100);
        }
        Architecture::Arm64 => {
            emu.set_reg("sp", caller_sp);
            emu.set_reg("x29", caller_sp + 0x100);
        }
        _ => {}
    }
    let res = emu.run_function(&zir);
    for idx in 0..6 {
        if let Some(reg) = abi_arg_reg_for_layout(arch, analysis.layout.format, idx) {
            let val = res.final_state.registers.get(reg).copied().unwrap_or(0);
            if val != 0 {
                out_regs.insert(reg.to_owned(), val);
            }
        }
    }
    for (addr, buf) in res.written_ranges {
        out_mem.push((addr, buf));
    }
    for (addr, buf) in res.stack_written_ranges {
        out_mem.push((addr, buf));
    }
    (out_regs, out_mem)
}

fn read_cstr_from_ranges(
    va: u64,
    written: &[(u64, Vec<u8>)],
    stack_written: &[(u64, Vec<u8>)],
) -> Option<String> {
    if va == 0 {
        return None;
    }
    for (base, buf) in written.iter().chain(stack_written.iter()) {
        let end = base.saturating_add(buf.len() as u64);
        if va >= *base && va < end {
            let start = (va - *base) as usize;
            let mut stop = start;
            while stop < buf.len() && buf[stop] != 0 && stop - start < 512 {
                stop += 1;
            }
            let slice = &buf[start..stop];
            let nul_term = stop < buf.len() && buf[stop] == 0;
            if is_plausible_recovered_string(slice, nul_term, false) {
                return Some(String::from_utf8_lossy(slice).into_owned());
            }
        }
    }
    None
}

/// Automatically discover candidate string-decryptor functions, recover call-site arguments,
/// run bounded `ZirEmulator` execution, and return provenance-tracked decrypted strings plus any
/// runtime-constructed crypto S-boxes/permutations observed during execution.
pub fn decrypt_strings_auto(
    analysis: &Analysis,
    cfg: &DecryptStringsConfig,
) -> DecryptStringsResult {
    let max_candidates = cfg.max_candidates.clamp(1, 32);
    let max_callsites = cfg.max_callsites.clamp(1, 128);
    let max_steps = cfg.max_steps.clamp(256, 200_000);
    let max_scan = analysis.functions.len().min(4096);

    let call_sites_map = collect_call_sites(analysis, max_scan);
    let mut scored: Vec<(u32, u64, usize, bool)> = Vec::new();
    for func in analysis.functions.iter().take(max_scan) {
        let fan_in = call_sites_map.get(&func.start).map_or(0, Vec::len);
        let (score, is_inline) = score_function(analysis, func.start, func.end, fan_in);
        if score >= 35 {
            scored.push((score, func.start, fan_in, is_inline));
        }
    }
    scored.sort_by(|a, b| b.0.cmp(&a.0).then_with(|| a.1.cmp(&b.1)));

    let mut result = DecryptStringsResult {
        candidates_scanned: max_scan,
        ..Default::default()
    };
    let mut seen_strings = BTreeSet::<(String, Option<u64>, u64)>::new();
    let mut seen_tables = BTreeSet::<(String, u64)>::new();

    for &(_score, dec_va, fan_in, is_inline) in scored.iter().take(max_candidates) {
        result.candidates_tried += 1;
        let sites = call_sites_map
            .get(&dec_va)
            .map(|v| v.as_slice())
            .unwrap_or(&[]);

        if fan_in >= 2 && !sites.is_empty() {
            for &(caller_va, cs_va) in sites.iter().take(max_callsites) {
                result.callsites_emulated += 1;
                let (mut regs, mut mem) = recover_callsite_args(analysis, caller_va, cs_va);
                // Seed a writable output buffer for pointer args that look unmapped/zero.
                let arch = analysis.layout.architecture;
                let arg0_reg = abi_arg_reg_for_layout(arch, analysis.layout.format, 0);
                let mut arg_ptrs = Vec::new();
                for idx in 0..4 {
                    if let Some(r) = abi_arg_reg_for_layout(arch, analysis.layout.format, idx)
                        && let Some(&v) = regs.get(r)
                    {
                        arg_ptrs.push(v);
                    }
                }
                if let Some(r0) = arg0_reg
                    && regs.get(r0).copied().unwrap_or(0) == 0
                {
                    let scratch = 0x5000_0000u64;
                    regs.insert(r0.to_owned(), scratch);
                    mem.push((scratch, vec![0u8; 256]));
                    arg_ptrs.push(scratch);
                }
                let Ok((emu_res, ())) = emulate_analysis_with_hooks(
                    analysis,
                    dec_va,
                    &regs,
                    &mem,
                    max_steps,
                    false,
                    |emu| {
                        emu.include_stack_strings = true;
                    },
                    |_| (),
                ) else {
                    continue;
                };
                let truncated = emu_res.stop_reason == EmuStopReason::StepLimitReached
                    || emu_res.unlifted_steps > 0;
                for tbl in emu_res.runtime_crypto_tables {
                    if seen_tables.insert((tbl.kind.clone(), tbl.address)) {
                        result.runtime_crypto_tables.push(tbl);
                    }
                }
                let mut emitted_any = false;
                // Check return value pointer and passed buffer pointers first for exact C-strings.
                for ptr in std::iter::once(emu_res.return_value).chain(arg_ptrs) {
                    if let Some(text) = read_cstr_from_ranges(
                        ptr,
                        &emu_res.written_ranges,
                        &emu_res.stack_written_ranges,
                    ) {
                        emitted_any = true;
                        if seen_strings.insert((text.clone(), Some(cs_va), dec_va)) {
                            result.recovered_strings.push(DecryptedString {
                                text,
                                call_site: Some(cs_va),
                                decryptor: dec_va,
                                buffer_va: ptr,
                                method: "callsite_emulation".into(),
                                steps: emu_res.steps_executed,
                                truncated,
                            });
                        }
                    }
                }
                if !emitted_any {
                    for (buf_va, text) in emu_res.recovered_strings {
                        if seen_strings.insert((text.clone(), Some(cs_va), dec_va)) {
                            result.recovered_strings.push(DecryptedString {
                                text,
                                call_site: Some(cs_va),
                                decryptor: dec_va,
                                buffer_va: buf_va,
                                method: "callsite_emulation".into(),
                                steps: emu_res.steps_executed,
                                truncated,
                            });
                        }
                    }
                }
            }
        } else if is_inline {
            let regs = BTreeMap::new();
            let Ok((emu_res, ())) = emulate_analysis_with_hooks(
                analysis,
                dec_va,
                &regs,
                &[],
                max_steps,
                false,
                |emu| {
                    emu.include_stack_strings = true;
                },
                |_| (),
            ) else {
                continue;
            };
            let truncated = emu_res.stop_reason == EmuStopReason::StepLimitReached
                || emu_res.unlifted_steps > 0;
            for tbl in
                detect_runtime_crypto_tables(&emu_res.written_ranges, &emu_res.stack_written_ranges)
            {
                if seen_tables.insert((tbl.kind.clone(), tbl.address)) {
                    result.runtime_crypto_tables.push(tbl);
                }
            }
            for (buf_va, text) in emu_res.recovered_strings {
                if seen_strings.insert((text.clone(), None, dec_va)) {
                    result.recovered_strings.push(DecryptedString {
                        text,
                        call_site: None,
                        decryptor: dec_va,
                        buffer_va: buf_va,
                        method: "stack_string".into(),
                        steps: emu_res.steps_executed,
                        truncated,
                    });
                }
            }
        }
    }

    result
}
