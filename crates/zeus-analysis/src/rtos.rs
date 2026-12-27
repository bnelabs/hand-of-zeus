#![forbid(unsafe_code)]

//! Pure-Rust RTOS structure recovery (`FreeRTOS`, `Zephyr RTOS`, `ThreadX`, `VxWorks`, `NuttX`):
//! recovers tasks/threads, entry addresses, stack sizes, priorities, queues, timers, and shell
//! command tables from both symbol-bearing and stripped binaries across ARM/Thumb, RISC-V,
//! Xtensa, and MIPS32.

use crate::Analysis;
use crate::tricore_calls::read_u32_at_va;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Endian, Layout};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RtosTask {
    pub name: String,
    pub entry_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stack_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub priority: Option<u64>,
    pub callsite_va: u64,
    pub rtos: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RtosQueue {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub length: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub item_size: Option<u64>,
    pub callsite_va: u64,
    pub rtos: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RtosTimer {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub callback_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub period: Option<u64>,
    pub callsite_va: u64,
    pub rtos: String,
    pub evidence: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RtosShellCommand {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub help: Option<String>,
    pub handler_va: u64,
    pub table_va: u64,
    pub rtos: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct RtosRecoveryReport {
    pub detected_rtos: Vec<String>,
    pub confidence: f32,
    pub tasks: Vec<RtosTask>,
    pub queues: Vec<RtosQueue>,
    pub timers: Vec<RtosTimer>,
    pub shell_commands: Vec<RtosShellCommand>,
}

fn read_cstr_at_va(layout: &Layout, payload: &[u8], va: u64, max_len: usize) -> Option<String> {
    let sec = layout.section(va)?;
    if sec.executable && sec.name.starts_with(".text") {
        return None;
    }
    let rel = usize::try_from(va.checked_sub(sec.address)?).ok()?;
    let bytes = sec.bytes(payload).get(rel..)?;
    let nul = bytes.iter().take(max_len).position(|&b| b == 0)?;
    if nul == 0 {
        return None;
    }
    let slice = &bytes[..nul];
    if slice.iter().all(|&b| (0x20..0x7F).contains(&b)) {
        Some(String::from_utf8_lossy(slice).into_owned())
    } else {
        None
    }
}

fn is_code_ptr(layout: &Layout, va: u64) -> bool {
    let clean = if matches!(layout.architecture, Architecture::Thumb | Architecture::Arm) {
        va & !1
    } else {
        va
    };
    clean != 0
        && layout
            .section(clean)
            .is_some_and(|s| s.executable && s.contains_file_address(clean))
}

fn clean_code_va(layout: &Layout, va: u64) -> u64 {
    if matches!(layout.architecture, Architecture::Thumb | Architecture::Arm) {
        va & !1
    } else {
        va
    }
}

fn detect_rtos_families(analysis: &Analysis) -> (Vec<String>, f32) {
    let mut scores: BTreeMap<&'static str, usize> = BTreeMap::new();
    for sym in analysis
        .functions
        .iter()
        .map(|f| f.name.as_str())
        .chain(analysis.layout.symbols.iter().map(|s| s.name.as_str()))
    {
        let low = sym.to_ascii_lowercase();
        if low.contains("xtaskcreate")
            || low.contains("pxcurrenttcb")
            || low.contains("vtaskstartscheduler")
            || low.contains("xqueuegenericcreate")
            || low.contains("xtimercreate")
        {
            *scores.entry("FreeRTOS").or_default() += 3;
        }
        if low.contains("k_thread_create")
            || low.contains("z_impl_k_thread")
            || low.contains("_k_thread")
            || low.contains("z_thread_")
            || low.contains("k_msgq")
        {
            *scores.entry("Zephyr").or_default() += 3;
        }
        if low.contains("tx_thread_create")
            || low.contains("_tx_thread_")
            || low.contains("tx_queue_create")
            || low.contains("tx_timer_create")
        {
            *scores.entry("ThreadX").or_default() += 3;
        }
        if low.contains("taskspawn")
            || low.contains("msgqcreate")
            || low.contains("wdstart")
            || low.contains("vxworks")
        {
            *scores.entry("VxWorks").or_default() += 3;
        }
        if low.contains("nxtask_create") || low.contains("nsh_builtin") || low.contains("nuttx") {
            *scores.entry("NuttX").or_default() += 3;
        }
        if low.contains("pal_task") || low.contains("pal_createtask") || low.contains("shannon") {
            *scores.entry("Shannon PAL").or_default() += 3;
        }
        if low.contains("kal_create_task")
            || low.contains("sys_comp_config_tbl")
            || low.contains("kal_init")
        {
            *scores.entry("MediaTek KAL").or_default() += 3;
        }
    }
    for s in &analysis.strings {
        let low = s.text.to_ascii_lowercase();
        if low.contains("freertos")
            || s.text == "IDLE"
            || s.text == "Tmr Svc"
            || low.contains("xtaskcreate")
            || low.contains("uxcurrentnumberoftasks")
        {
            *scores.entry("FreeRTOS").or_default() += 1;
        }
        if low.contains("booting zephyr")
            || low.contains("zephyr")
            || low.contains("z_thread")
            || low.contains("k_thread")
        {
            *scores.entry("Zephyr").or_default() += 1;
        }
        if low.contains("threadx") || low.contains("express logic") || low.contains("tx_thread") {
            *scores.entry("ThreadX").or_default() += 1;
        }
        if low.contains("vxworks") || low.contains("wind river") || s.text == "tRootTask" {
            *scores.entry("VxWorks").or_default() += 1;
        }
        if low.contains("nuttx") || low.contains("nuttshell") || low.contains("nsh>") {
            *scores.entry("NuttX").or_default() += 1;
        }
        if low.contains("pal_task") || low.contains("pal_msg") || low.contains("shannon") {
            *scores.entry("Shannon PAL").or_default() += 1;
        }
        if low.contains("kal_create_task") || low.contains("kal_fatal_error") {
            *scores.entry("MediaTek KAL").or_default() += 1;
        }
    }
    let mut detected: Vec<(&str, usize)> = scores.into_iter().filter(|&(_, sc)| sc >= 1).collect();
    detected.sort_by_key(|a| std::cmp::Reverse(a.1));
    let max_score = detected.first().map_or(0, |x| x.1);
    let conf = ((max_score as f32) / 6.0).clamp(0.0, 1.0);
    (
        detected.into_iter().map(|(k, _)| k.to_string()).collect(),
        conf,
    )
}

fn reg_arg_index(arch: Architecture, name: &str) -> Option<usize> {
    let n = name.trim();
    match arch {
        Architecture::Arm | Architecture::Thumb => match n {
            "r0" | "a1" => Some(0),
            "r1" | "a2" => Some(1),
            "r2" | "a3" => Some(2),
            "r3" | "a4" => Some(3),
            _ => None,
        },
        Architecture::Arm64 => match n {
            "x0" | "w0" => Some(0),
            "x1" | "w1" => Some(1),
            "x2" | "w2" => Some(2),
            "x3" | "w3" => Some(3),
            "x4" | "w4" => Some(4),
            "x5" | "w5" => Some(5),
            _ => None,
        },
        Architecture::RiscV32 | Architecture::RiscV64 => match n {
            "a0" | "x10" => Some(0),
            "a1" | "x11" => Some(1),
            "a2" | "x12" => Some(2),
            "a3" | "x13" => Some(3),
            "a4" | "x14" => Some(4),
            "a5" | "x15" => Some(5),
            _ => None,
        },
        Architecture::Xtensa => match n {
            // Windowed call4/call8/call12 arguments appear in a6..a11 / a10..a15, call0 in a2..a7
            "a2" => Some(0),
            "a3" => Some(1),
            "a4" => Some(2),
            "a5" => Some(3),
            "a6" => Some(0),
            "a7" => Some(1),
            "a8" => Some(2),
            "a9" => Some(3),
            "a10" => Some(0),
            "a11" => Some(1),
            "a12" => Some(2),
            "a13" => Some(3),
            "a14" => Some(4),
            "a15" => Some(5),
            _ => None,
        },
        Architecture::Mips32 | Architecture::Mips64 => match n {
            "$a0" => Some(0),
            "$a1" => Some(1),
            "$a2" => Some(2),
            "$a3" => Some(3),
            _ => None,
        },
        _ => None,
    }
}

/// Evaluate the first 6 argument registers leading into a call instruction at `call_idx`,
/// and also return the resolved indirect target VA (e.g. RISC-V `auipc` + `jalr`) if any.
fn resolve_call_args_and_target(
    rows: &[Instruction],
    call_idx: usize,
    layout: &Layout,
    payload: &[u8],
) -> ([Option<u64>; 6], Option<u64>) {
    let mut args = [None::<u64>; 6];
    let arch = layout.architecture;
    let start = call_idx.saturating_sub(36);
    // Track simple register values for common immediate/literal/pc-rel patterns
    let mut reg_vals: BTreeMap<String, u64> = BTreeMap::new();
    if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
        reg_vals.insert("zero".into(), 0);
        reg_vals.insert("x0".into(), 0);
    }
    let set_reg = |reg_vals: &mut BTreeMap<String, u64>,
                   args: &mut [Option<u64>; 6],
                   name: &str,
                   val: u64| {
        let key = name.trim();
        reg_vals.insert(key.to_owned(), val);
        if let Some(i) = reg_arg_index(arch, key) {
            args[i] = Some(val);
        }
    };
    for row in &rows[start..call_idx] {
        if row.flow != Flow::Linear && row.address != rows[start].address {
            // Reset if crossing a return or previous unrelated call
            if matches!(row.flow, Flow::Return | Flow::Call) {
                reg_vals.clear();
                if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
                    reg_vals.insert("zero".into(), 0);
                    reg_vals.insert("x0".into(), 0);
                }
                args = [None; 6];
            }
        }
        let m = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let ops = split_operands(&row.operands);
        match (m, ops.as_slice()) {
            ("ldr", [dst, _]) | ("l32r", [dst, _]) => {
                if let Some(dt) = row.data_target
                    && let Some(val) = read_u32_at_va(layout, payload, dt)
                {
                    set_reg(&mut reg_vals, &mut args, dst, u64::from(val));
                }
            }
            ("adr" | "adrp", [dst, _]) => {
                if let Some(dt) = row.data_target {
                    set_reg(&mut reg_vals, &mut args, dst, dt);
                }
            }
            ("mov" | "movs" | "movw" | "movi" | "c.li" | "li" | "mv" | "c.mv", [dst, src]) => {
                let resolved = signed_immediate(src)
                    .map(|v| v as u64)
                    .or_else(|| reg_vals.get(src.trim()).copied());
                if let Some(v) = resolved {
                    set_reg(&mut reg_vals, &mut args, dst, v);
                }
            }
            ("movt", [dst, src]) => {
                if let Some(hi) = signed_immediate(src) {
                    let lo = reg_vals.get(dst.trim()).copied().unwrap_or(0) & 0xFFFF;
                    let v = lo | (((hi as u64) & 0xFFFF) << 16);
                    set_reg(&mut reg_vals, &mut args, dst, v);
                }
            }
            ("auipc", [dst, imm]) => {
                if let Some(v) = signed_immediate(imm) {
                    let off = i64::from(((v as u32) << 12) as i32);
                    let val = row.address.wrapping_add_signed(off);
                    set_reg(&mut reg_vals, &mut args, dst, val);
                }
            }
            ("addi" | "add" | "adds" | "addiu" | "c.addi", [dst, src, imm]) => {
                let d = dst.trim();
                let s = src.trim();
                if let (Some(&base), Some(off)) = (reg_vals.get(s), signed_immediate(imm)) {
                    set_reg(&mut reg_vals, &mut args, d, base.wrapping_add_signed(off));
                } else if matches!(s, "pc" | "r15")
                    && let Some(dt) = row.data_target
                {
                    set_reg(&mut reg_vals, &mut args, d, dt);
                }
            }
            ("c.addi", [dst, imm]) => {
                let d = dst.trim();
                if let (Some(&base), Some(off)) = (reg_vals.get(d), signed_immediate(imm)) {
                    set_reg(&mut reg_vals, &mut args, d, base.wrapping_add_signed(off));
                }
            }
            ("lui", [dst, imm]) => {
                if let Some(v) = signed_immediate(imm) {
                    let val = if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
                        i64::from(((v as u32) << 12) as i32) as u64
                    } else {
                        (v as u64) << 16
                    };
                    set_reg(&mut reg_vals, &mut args, dst, val);
                }
            }
            ("c.lui", [dst, imm]) => {
                if let Some(v) = signed_immediate(imm) {
                    let val = if (v & 0xFFF) == 0 && v != 0 {
                        v as u64
                    } else {
                        i64::from(((v as u32) << 12) as i32) as u64
                    };
                    set_reg(&mut reg_vals, &mut args, dst, val);
                }
            }
            ("ori", [dst, src, imm]) => {
                if let (Some(&base), Some(v)) = (reg_vals.get(src.trim()), signed_immediate(imm)) {
                    set_reg(&mut reg_vals, &mut args, dst, base | (v as u64 & 0xFFFF));
                }
            }
            ("str" | "sw" | "s32i", [src, mem]) => {
                // Capture stack-passed arg4 / arg5 (e.g. `str r0, [sp, #0]` or `[sp, #4]`)
                if (mem.contains("sp") || mem.contains("a1"))
                    && let Some(val) = reg_vals.get(src.trim()).copied()
                {
                    if mem.contains("#4") || mem.contains("4(") {
                        args[5] = args[5].or(Some(val));
                    } else if mem.contains("sp]") || mem.contains("#0") || mem.contains("0(") {
                        args[4] = args[4].or(Some(val));
                    }
                }
            }
            _ => {}
        }
    }
    let mut resolved_target = rows[call_idx].target.map(|t| clean_code_va(layout, t));
    if resolved_target.is_none()
        && matches!(arch, Architecture::RiscV32 | Architecture::RiscV64)
        && rows[call_idx].mnemonic == "jalr"
    {
        let ops = split_operands(&rows[call_idx].operands);
        if let [_, mem] = ops.as_slice()
            && let Some((off_str, rs_str)) = mem.split_once('(')
            && let Some(off) = signed_immediate(off_str)
            && let Some(&base) = reg_vals.get(rs_str.trim_end_matches(')'))
        {
            let target = base.wrapping_add_signed(off) & !1;
            if is_code_ptr(layout, target) {
                resolved_target = Some(clean_code_va(layout, target));
            }
        }
    }
    (args, resolved_target)
}

/// Recover RTOS tasks, queues, timers, and shell command tables from `analysis`.
pub fn recover_rtos_structures(analysis: &Analysis) -> RtosRecoveryReport {
    let (mut detected_rtos, mut confidence) = detect_rtos_families(analysis);
    let layout = &analysis.layout;
    let payload = &analysis.bytes[layout.slice.clone()];
    let rows_cow = analysis.decode_index_range(0..analysis.instruction_count());
    let rows = rows_cow.as_ref();

    let mut tasks = Vec::new();
    let mut queues = Vec::new();
    let mut timers = Vec::new();
    let mut shell_commands = Vec::new();
    let mut seen_task_keys = BTreeSet::new();
    let mut seen_shell_keys = BTreeSet::new();

    // Build reverse lookup for known RTOS API function addresses
    let mut api_by_va: BTreeMap<u64, (&'static str, &'static str)> = BTreeMap::new();
    for (va, name) in analysis
        .functions
        .iter()
        .map(|f| (f.start, f.name.as_str()))
        .chain(
            analysis
                .layout
                .symbols
                .iter()
                .filter_map(|s| s.address.map(|a| (a, s.name.as_str()))),
        )
    {
        let low = name.to_ascii_lowercase();
        if low.contains("xtaskcreatepinnedtocore") {
            api_by_va.insert(va, ("FreeRTOS", "xTaskCreatePinnedToCore"));
        } else if low.contains("xtaskcreatestatic") {
            api_by_va.insert(va, ("FreeRTOS", "xTaskCreateStatic"));
        } else if low.contains("xtaskcreate") {
            api_by_va.insert(va, ("FreeRTOS", "xTaskCreate"));
        } else if low.contains("xqueuegenericcreate") || low.contains("xqueuecreatestatic") {
            api_by_va.insert(va, ("FreeRTOS", "xQueueCreate"));
        } else if low.contains("xtimercreate") {
            api_by_va.insert(va, ("FreeRTOS", "xTimerCreate"));
        } else if low.contains("k_thread_create") {
            api_by_va.insert(va, ("Zephyr", "k_thread_create"));
        } else if low.contains("k_msgq_init") {
            api_by_va.insert(va, ("Zephyr", "k_msgq_init"));
        } else if low.contains("k_timer_init") {
            api_by_va.insert(va, ("Zephyr", "k_timer_init"));
        } else if low.contains("tx_thread_create") {
            api_by_va.insert(va, ("ThreadX", "tx_thread_create"));
        } else if low.contains("tx_queue_create") {
            api_by_va.insert(va, ("ThreadX", "tx_queue_create"));
        } else if low.contains("tx_timer_create") {
            api_by_va.insert(va, ("ThreadX", "tx_timer_create"));
        } else if low == "taskspawn" || low.ends_with("::taskspawn") {
            api_by_va.insert(va, ("VxWorks", "taskSpawn"));
        } else if low == "msgqcreate" {
            api_by_va.insert(va, ("VxWorks", "msgQCreate"));
        } else if low == "wdstart" {
            api_by_va.insert(va, ("VxWorks", "wdStart"));
        } else if low.contains("nxtask_create") || low == "task_create" {
            api_by_va.insert(va, ("NuttX", "nxtask_create"));
        }
    }

    // In stripped binaries, first identify shared k_thread_create / xTaskCreateStatic callees
    // by callsite argument structure across callsites (only when RTOS family is detected).
    let mut stripped_zephyr_create_callees: BTreeSet<u64> = BTreeSet::new();
    let mut stripped_freertos_static_callees: BTreeSet<u64> = BTreeSet::new();
    if !detected_rtos.is_empty() {
        let mut zephyr_counts: BTreeMap<u64, usize> = BTreeMap::new();
        let mut freertos_static_counts: BTreeMap<u64, usize> = BTreeMap::new();
        let is_zephyr = detected_rtos.iter().any(|r| r == "Zephyr");
        let is_freertos = detected_rtos.iter().any(|r| r == "FreeRTOS");
        for (idx, row) in rows.iter().enumerate() {
            if row.flow != Flow::Call {
                continue;
            }
            let (args, opt_target) = resolve_call_args_and_target(rows, idx, layout, payload);
            let Some(target) = opt_target else {
                continue;
            };
            if api_by_va.contains_key(&target) {
                continue;
            }
            if is_zephyr
                && let Some(entry_raw) = args[3]
                && is_code_ptr(layout, entry_raw)
                && args[2].is_some_and(|st| (64..=65536).contains(&st) && st % 8 == 0)
            {
                *zephyr_counts.entry(target).or_default() += 1;
            }
            if is_freertos
                && let (Some(entry_raw), Some(name_va)) = (args[0], args[1])
                && is_code_ptr(layout, entry_raw)
                && let Some(name) = read_cstr_at_va(layout, payload, name_va, 32)
                && name.len() >= 2
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' ' | b'.'))
            {
                *freertos_static_counts.entry(target).or_default() += 1;
            }
        }
        for (va, cnt) in zephyr_counts {
            if cnt >= 2 {
                stripped_zephyr_create_callees.insert(va);
            }
        }
        for (va, cnt) in freertos_static_counts {
            if cnt >= 2 {
                stripped_freertos_static_callees.insert(va);
            }
        }
    }

    for (idx, row) in rows.iter().enumerate() {
        if row.flow != Flow::Call {
            continue;
        }
        let (args, opt_target) = resolve_call_args_and_target(rows, idx, layout, payload);
        let Some(target) = opt_target else {
            continue;
        };
        if let Some(&(rtos, api)) = api_by_va.get(&target) {
            match api {
                "xTaskCreate" | "xTaskCreatePinnedToCore" | "xTaskCreateStatic" => {
                    if let Some(entry_raw) = args[0].filter(|&v| is_code_ptr(layout, v)) {
                        let entry_va = clean_code_va(layout, entry_raw);
                        let name = args[1]
                            .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                            .unwrap_or_else(|| format!("task_{entry_va:X}"));
                        if seen_task_keys.insert((entry_va, row.address)) {
                            tasks.push(RtosTask {
                                name,
                                entry_va,
                                stack_size: args[2],
                                priority: args[4].or(args[3]),
                                callsite_va: row.address,
                                rtos: rtos.into(),
                                evidence: format!("Symbol callsite to {api}"),
                            });
                        }
                    }
                }
                "xQueueCreate" => {
                    queues.push(RtosQueue {
                        name: format!("queue_0x{:X}", row.address),
                        length: args[0],
                        item_size: args[1],
                        callsite_va: row.address,
                        rtos: rtos.into(),
                        evidence: format!("Symbol callsite to {api}"),
                    });
                }
                "xTimerCreate" => {
                    let name = args[0]
                        .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                        .unwrap_or_else(|| format!("timer_0x{:X}", row.address));
                    let callback_va = args[4]
                        .filter(|&v| is_code_ptr(layout, v))
                        .map(|v| clean_code_va(layout, v));
                    timers.push(RtosTimer {
                        name,
                        callback_va,
                        period: args[1],
                        callsite_va: row.address,
                        rtos: rtos.into(),
                        evidence: format!("Symbol callsite to {api}"),
                    });
                }
                "k_thread_create" => {
                    // k_thread_create(new_thread, stack, stack_size, entry, p1, p2, p3, prio, ...)
                    if let Some(entry_raw) = args[3].filter(|&v| is_code_ptr(layout, v)) {
                        let entry_va = clean_code_va(layout, entry_raw);
                        if seen_task_keys.insert((entry_va, row.address)) {
                            tasks.push(RtosTask {
                                name: format!("zephyr_thread_{entry_va:X}"),
                                entry_va,
                                stack_size: args[2],
                                priority: args[5].or(args[4]),
                                callsite_va: row.address,
                                rtos: "Zephyr".into(),
                                evidence: "Symbol callsite to k_thread_create".into(),
                            });
                        }
                    }
                }
                "k_msgq_init" => queues.push(RtosQueue {
                    name: format!("k_msgq_0x{:X}", row.address),
                    length: args[3],
                    item_size: args[2],
                    callsite_va: row.address,
                    rtos: "Zephyr".into(),
                    evidence: "Symbol callsite to k_msgq_init".into(),
                }),
                "k_timer_init" => timers.push(RtosTimer {
                    name: format!("k_timer_0x{:X}", row.address),
                    callback_va: args[1]
                        .filter(|&v| is_code_ptr(layout, v))
                        .map(|v| clean_code_va(layout, v)),
                    period: None,
                    callsite_va: row.address,
                    rtos: "Zephyr".into(),
                    evidence: "Symbol callsite to k_timer_init".into(),
                }),
                "tx_thread_create" => {
                    // tx_thread_create(thread_ptr, name, entry_fn, entry_input, stack_start, stack_size, prio, ...)
                    if let Some(entry_raw) = args[2].filter(|&v| is_code_ptr(layout, v)) {
                        let entry_va = clean_code_va(layout, entry_raw);
                        let name = args[1]
                            .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                            .unwrap_or_else(|| format!("tx_thread_{entry_va:X}"));
                        if seen_task_keys.insert((entry_va, row.address)) {
                            tasks.push(RtosTask {
                                name,
                                entry_va,
                                stack_size: args[5],
                                priority: None,
                                callsite_va: row.address,
                                rtos: "ThreadX".into(),
                                evidence: "Symbol callsite to tx_thread_create".into(),
                            });
                        }
                    }
                }
                "tx_queue_create" => queues.push(RtosQueue {
                    name: args[1]
                        .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                        .unwrap_or_else(|| format!("tx_queue_0x{:X}", row.address)),
                    length: args[3],
                    item_size: args[2],
                    callsite_va: row.address,
                    rtos: "ThreadX".into(),
                    evidence: "Symbol callsite to tx_queue_create".into(),
                }),
                "tx_timer_create" => timers.push(RtosTimer {
                    name: args[1]
                        .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                        .unwrap_or_else(|| format!("tx_timer_0x{:X}", row.address)),
                    callback_va: args[2]
                        .filter(|&v| is_code_ptr(layout, v))
                        .map(|v| clean_code_va(layout, v)),
                    period: args[4],
                    callsite_va: row.address,
                    rtos: "ThreadX".into(),
                    evidence: "Symbol callsite to tx_timer_create".into(),
                }),
                "taskSpawn" => {
                    // taskSpawn(name, prio, options, stackSize, entryPt, ...)
                    if let Some(entry_raw) = args[4].filter(|&v| is_code_ptr(layout, v)) {
                        let entry_va = clean_code_va(layout, entry_raw);
                        let name = args[0]
                            .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                            .unwrap_or_else(|| format!("vx_task_{entry_va:X}"));
                        if seen_task_keys.insert((entry_va, row.address)) {
                            tasks.push(RtosTask {
                                name,
                                entry_va,
                                stack_size: args[3],
                                priority: args[1],
                                callsite_va: row.address,
                                rtos: "VxWorks".into(),
                                evidence: "Symbol callsite to taskSpawn".into(),
                            });
                        }
                    }
                }
                "nxtask_create" => {
                    // nxtask_create(name, prio, stack_size, entry, argv)
                    if let Some(entry_raw) = args[3].filter(|&v| is_code_ptr(layout, v)) {
                        let entry_va = clean_code_va(layout, entry_raw);
                        let name = args[0]
                            .and_then(|p| read_cstr_at_va(layout, payload, p, 48))
                            .unwrap_or_else(|| format!("nuttx_task_{entry_va:X}"));
                        if seen_task_keys.insert((entry_va, row.address)) {
                            tasks.push(RtosTask {
                                name,
                                entry_va,
                                stack_size: args[2],
                                priority: args[1],
                                callsite_va: row.address,
                                rtos: "NuttX".into(),
                                evidence: "Symbol callsite to nxtask_create".into(),
                            });
                        }
                    }
                }
                _ => {}
            }
        } else if !detected_rtos.is_empty() {
            if stripped_zephyr_create_callees.contains(&target)
                && let Some(entry_raw) = args[3].filter(|&v| is_code_ptr(layout, v))
            {
                let entry_va = clean_code_va(layout, entry_raw);
                if seen_task_keys.insert((entry_va, row.address)) {
                    tasks.push(RtosTask {
                        name: format!("zephyr_thread_{entry_va:X}"),
                        entry_va,
                        stack_size: args[2],
                        priority: args[5].or(args[4]),
                        callsite_va: row.address,
                        rtos: "Zephyr".into(),
                        evidence: "Stripped k_thread_create callsite signature".into(),
                    });
                }
                continue;
            }
            // Stripped fallback: look for callsites passing `(code_ptr, ascii_task_name, stack_size_64..=131072, ...)`
            // or repeated static-create callees `(code_ptr, ascii_task_name, ...)`
            if let (Some(entry_raw), Some(name_va)) = (args[0], args[1])
                && is_code_ptr(layout, entry_raw)
                && let Some(name) = read_cstr_at_va(layout, payload, name_va, 32)
                && name.len() >= 2
                && name
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b' ' | b'.'))
                && (args[2].is_some_and(|st| (64..=131072).contains(&st))
                    || stripped_freertos_static_callees.contains(&target))
            {
                let entry_va = clean_code_va(layout, entry_raw);
                if seen_task_keys.insert((entry_va, row.address)) {
                    tasks.push(RtosTask {
                        name,
                        entry_va,
                        stack_size: args[2],
                        priority: args[4].or(args[3]),
                        callsite_va: row.address,
                        rtos: detected_rtos[0].clone(),
                        evidence: "Stripped callsite signature (entry_fn, task_name, stack_depth)"
                            .into(),
                    });
                }
            }
        }
    }

    // Scan .rodata/.data descriptor tables (Zephyr static threads/shell, FreeRTOS+CLI, NuttX builtins)
    let ptr_size = if layout.bits >= 64 { 8 } else { 4 };
    if ptr_size == 4 {
        for sec in &layout.sections {
            if sec.executable || sec.backed_size() < 16 {
                continue;
            }
            let sec_bytes = sec.bytes(payload);
            let mut off = 0usize;
            while off + 16 <= sec_bytes.len() && shell_commands.len() < 128 {
                let w0 = match layout.endian {
                    Endian::Little => {
                        u32::from_le_bytes(sec_bytes[off..off + 4].try_into().unwrap())
                    }
                    Endian::Big => u32::from_be_bytes(sec_bytes[off..off + 4].try_into().unwrap()),
                };
                let w1 = match layout.endian {
                    Endian::Little => {
                        u32::from_le_bytes(sec_bytes[off + 4..off + 8].try_into().unwrap())
                    }
                    Endian::Big => {
                        u32::from_be_bytes(sec_bytes[off + 4..off + 8].try_into().unwrap())
                    }
                };
                let w2 = match layout.endian {
                    Endian::Little => {
                        u32::from_le_bytes(sec_bytes[off + 8..off + 12].try_into().unwrap())
                    }
                    Endian::Big => {
                        u32::from_be_bytes(sec_bytes[off + 8..off + 12].try_into().unwrap())
                    }
                };
                let w3 = match layout.endian {
                    Endian::Little => {
                        u32::from_le_bytes(sec_bytes[off + 12..off + 16].try_into().unwrap())
                    }
                    Endian::Big => {
                        u32::from_be_bytes(sec_bytes[off + 12..off + 16].try_into().unwrap())
                    }
                };

                // Pattern A: FreeRTOS+CLI / Zephyr Shell static entry: (cmd_str, help_str, handler_or_subcmd, handler_or_nparams)
                let cmd_in_data = layout.section(u64::from(w0)).is_some_and(|s| !s.executable);
                if cmd_in_data
                    && let Some(cmd) = read_cstr_at_va(layout, payload, u64::from(w0), 32)
                    && is_valid_shell_cmd_name(&cmd)
                {
                    let help_in_data = layout.section(u64::from(w1)).is_some_and(|s| !s.executable);
                    let help = if help_in_data {
                        read_cstr_at_va(layout, payload, u64::from(w1), 160).filter(|h| {
                            h.len() >= 4
                                && !h.eq_ignore_ascii_case(&cmd)
                                && h.bytes().all(|b| (0x20..=0x7E).contains(&b))
                        })
                    } else {
                        None
                    };
                    if help.is_some()
                        && is_code_ptr(layout, u64::from(w2))
                        && (w3 as i32) >= -1
                        && (w3 as i32) <= 16
                    {
                        let handler = clean_code_va(layout, u64::from(w2));
                        let table_va = sec.address + off as u64;
                        if is_plausible_shell_handler(analysis, handler)
                            && seen_shell_keys.insert((cmd.clone(), handler))
                        {
                            shell_commands.push(RtosShellCommand {
                                name: cmd,
                                help,
                                handler_va: handler,
                                table_va,
                                rtos: if detected_rtos.is_empty() {
                                    "FreeRTOS".into()
                                } else {
                                    detected_rtos[0].clone()
                                },
                            });
                            off += 16;
                            continue;
                        }
                    } else if is_code_ptr(layout, u64::from(w3))
                        && help.is_some()
                        && (detected_rtos.is_empty() || detected_rtos.iter().any(|r| r == "Zephyr"))
                    {
                        let handler = clean_code_va(layout, u64::from(w3));
                        let table_va = sec.address + off as u64;
                        if is_plausible_shell_handler(analysis, handler)
                            && seen_shell_keys.insert((cmd.clone(), handler))
                        {
                            shell_commands.push(RtosShellCommand {
                                name: cmd,
                                help,
                                handler_va: handler,
                                table_va,
                                rtos: "Zephyr".into(),
                            });
                            off += 16;
                            continue;
                        }
                    } else if (1..=255).contains(&w1)
                        && (256..=65536).contains(&w2)
                        && is_code_ptr(layout, u64::from(w3))
                        && (detected_rtos.is_empty() || detected_rtos.iter().any(|r| r == "NuttX"))
                    {
                        // NuttX nsh_builtin: (name_ptr, priority, stacksize, main_fn_ptr)
                        let handler = clean_code_va(layout, u64::from(w3));
                        let table_va = sec.address + off as u64;
                        if is_plausible_shell_handler(analysis, handler)
                            && seen_shell_keys.insert((cmd.clone(), handler))
                        {
                            shell_commands.push(RtosShellCommand {
                                name: cmd,
                                help: None,
                                handler_va: handler,
                                table_va,
                                rtos: "NuttX".into(),
                            });
                            off += 16;
                            continue;
                        }
                    }
                }
                off += 4;
            }
        }
    }

    if detected_rtos.is_empty()
        && (!tasks.is_empty() || !shell_commands.is_empty())
        && let Some(first_rtos) = tasks
            .first()
            .map(|t| t.rtos.clone())
            .or_else(|| shell_commands.first().map(|s| s.rtos.clone()))
    {
        detected_rtos.push(first_rtos);
        confidence = confidence.max(0.6);
    }

    RtosRecoveryReport {
        detected_rtos,
        confidence,
        tasks,
        queues,
        timers,
        shell_commands,
    }
}

fn is_valid_shell_cmd_name(s: &str) -> bool {
    let bytes = s.as_bytes();
    (3..=32).contains(&bytes.len())
        && bytes[0].is_ascii_alphabetic()
        && bytes
            .iter()
            .all(|&b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
}

fn is_plausible_shell_handler(analysis: &Analysis, handler_va: u64) -> bool {
    analysis.function(handler_va).is_some()
        || analysis
            .layout
            .symbols
            .iter()
            .any(|s| s.address.map(|a| clean_code_va(&analysis.layout, a)) == Some(handler_va))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Endian, Section, Symbol, SymbolKind};

    #[test]
    fn recovers_freertos_and_zephyr_shell_and_task_structures() {
        // Thumb-2 binary calling xTaskCreate(sensor_task, "sensor", 512, NULL, 2, NULL) + FreeRTOS+CLI table
        // Layout: .text at 0x0800_0000, .rodata at 0x0800_1000
        let mut img = vec![0u8; 0x1200];
        // 0x0800_0000 main: ldr r0, [pc, #12] (0x08000010 -> sensor_task); ldr r1, [pc, #12] (0x08000014 -> "sensor"); mov.w r2, #512; movs r3, #0; bl xTaskCreate (0x08000040); bx lr
        // Let's use exact Thumb-2 encodings:
        // 0x00: ldr r0, [pc, #16] -> 0x4804 (pc+4+16 = 0x14)
        // 0x02: ldr r1, [pc, #16] -> 0x4904 (pc+6+16 -> aligned 4+16 = 0x14? Wait: 0x02+4=6, align4(6)=4, 4+20=0x18 -> 0x4905)
        // 0x04: mov.w r2, #512 (0xf44f 0x7200)
        // 0x08: movs r3, #0 (0x2300)
        // 0x0a: bl +0x32 -> 0x08000040 (offset +0x32 -> 0x0a+4+0x32 = 0x40 => imm11 = 0x19 => f000 f819)
        // 0x0e: bx lr (0x4770)
        // 0x10: nop (0xbf00 bf00)
        // 0x14: .word 0x08000081 (sensor_task | 1)
        // 0x18: .word 0x08001000 ("sensor")
        let code: [u8; 28] = [
            0x04, 0x48, // ldr r0, [pc, #16] -> 0x14
            0x05, 0x49, // ldr r1, [pc, #20] -> 0x18
            0x4f, 0xf4, 0x00, 0x72, // mov.w r2, #512
            0x00, 0x23, // movs r3, #0
            0x00, 0xf0, 0x19, 0xf8, // bl 0x08000040
            0x70, 0x47, // bx lr
            0x00, 0xbf, 0x00, 0xbf, // nop, nop
            0x81, 0x00, 0x00, 0x08, // literal sensor_task
            0x00, 0x10, 0x00, 0x08, // literal "sensor"
        ];
        img[0..code.len()].copy_from_slice(&code);
        img[0x40..0x42].copy_from_slice(&[0x70, 0x47]); // xTaskCreate stub bx lr
        img[0x80..0x82].copy_from_slice(&[0x70, 0x47]); // sensor_task bx lr
        // .rodata at 0x1000: "sensor\0", "FreeRTOS\0", "help\0", "Show help\0", CLI_Command_Definition_t at 0x1040
        img[0x1000..0x1007].copy_from_slice(b"sensor\0");
        img[0x1010..0x1019].copy_from_slice(b"FreeRTOS\0");
        img[0x1020..0x1025].copy_from_slice(b"help\0");
        img[0x1028..0x1032].copy_from_slice(b"Show help\0");
        img[0x1040..0x1044].copy_from_slice(&0x0800_1020_u32.to_le_bytes());
        img[0x1044..0x1048].copy_from_slice(&0x0800_1028_u32.to_le_bytes());
        img[0x1048..0x104c].copy_from_slice(&0x0800_0081_u32.to_le_bytes());
        img[0x104c..0x1050].copy_from_slice(&0u32.to_le_bytes());

        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..img.len();
        layout.entry = Some(0x0800_0000);
        layout.symbols.push(Symbol {
            name: "xTaskCreate".into(),
            address: Some(0x0800_0040),
            size: 2,
            kind: SymbolKind::Function,
        });
        layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x0800_0000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Data".into(),
            name: ".rodata".into(),
            address: 0x0800_1000,
            size: 0x200,
            offset: 0x1000,
            file_size: 0x200,
            executable: false,
            writable: false,
            data: None,
        });

        let analysis = Analysis::with_layout(Arc::from(img), layout, &mut |_| {});
        let report = recover_rtos_structures(&analysis);
        assert!(report.detected_rtos.contains(&"FreeRTOS".to_string()));
        assert_eq!(report.tasks.len(), 1);
        assert_eq!(report.tasks[0].name, "sensor");
        assert_eq!(report.tasks[0].entry_va, 0x0800_0080);
        assert_eq!(report.tasks[0].stack_size, Some(512));
        assert_eq!(report.shell_commands.len(), 1);
        assert_eq!(report.shell_commands[0].name, "help");
    }

    #[test]
    fn rejects_short_or_executable_section_shell_command_false_positives() {
        let mut img = vec![0u8; 0x1200];
        // Put Xtensa-like "6A\0" bytes inside executable .text at 0x0800_0040
        img[0x40..0x43].copy_from_slice(b"6A\0");
        img[0x80..0x82].copy_from_slice(&[0x70, 0x47]); // bx lr
        // .rodata fake entry pointing w0 into executable .text ("6A") and w1 into "6A"
        img[0x1040..0x1044].copy_from_slice(&0x0800_0040_u32.to_le_bytes());
        img[0x1044..0x1048].copy_from_slice(&0x0800_0040_u32.to_le_bytes());
        img[0x1048..0x104c].copy_from_slice(&0x0800_0081_u32.to_le_bytes());
        img[0x104c..0x1050].copy_from_slice(&0u32.to_le_bytes());
        // Valid-charset data strings where help == name (must also be rejected)
        img[0x1000..0x1005].copy_from_slice(b"ping\0");
        img[0x1060..0x1064].copy_from_slice(&0x0800_1000_u32.to_le_bytes());
        img[0x1064..0x1068].copy_from_slice(&0x0800_1000_u32.to_le_bytes());
        img[0x1068..0x106c].copy_from_slice(&0u32.to_le_bytes());
        img[0x106c..0x1070].copy_from_slice(&0x0800_0081_u32.to_le_bytes());
        img[0x1010..0x1019].copy_from_slice(b"FreeRTOS\0");

        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..img.len();
        layout.entry = Some(0x0800_0080);
        layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x0800_0000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Data".into(),
            name: ".rodata".into(),
            address: 0x0800_1000,
            size: 0x200,
            offset: 0x1000,
            file_size: 0x200,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(img), layout, &mut |_| {});
        let report = recover_rtos_structures(&analysis);
        assert!(
            report.shell_commands.is_empty(),
            "unexpected shell FPs: {:?}",
            report.shell_commands
        );
    }
}
