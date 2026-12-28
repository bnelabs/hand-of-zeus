#![forbid(unsafe_code)]
//! Whole-binary and call-subgraph bottom-up Tarjan SCC interprocedural summary propagation.
//!
//! Computes lightweight local summary facts per function in parallel without lifting transitive
//! callees, then propagates `noreturn`, arities, parameter pointer-ness / byte widths, return
//! presence/widths, `sret_x8`, stack arguments, stack delta, and preserved registers in reverse
//! topological SCC order.

use crate::call_graph::{AbiReads, call_target, function_reads_live_in_x8, is_known_noreturn_name};
use crate::native_types::entry_stack_arguments;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque};
use std::sync::OnceLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeus_analysis::analysis::{Analysis, Function};
use zeus_core::arch::Architecture;
use zeus_core::db::StoredInterprocSummary;
use zeus_ir::{Op, Space, VarNode, ZirFunction, lift_blocks};
use zeus_types::{TypeKind, TypeLibrary, default_convention, floating_registers, param_registers};

pub(crate) const MAX_INTERPROC_LOCAL_INSNS: usize = 4_000;
const EXPORT_RETRY_LOCAL_INSNS: usize = 24_000;
const MAX_SUBGRAPH_SCAN_STEPS: usize = 512;

fn shared_default_type_library() -> &'static TypeLibrary {
    static DEFAULT: OnceLock<TypeLibrary> = OnceLock::new();
    DEFAULT.get_or_init(TypeLibrary::default)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct ExportAritySummary {
    pub gp_arity: usize,
    pub fp_arity: usize,
    pub has_sret_x8: bool,
    pub exportable: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum BlockStep {
    Call { target: Option<u64>, is_tail: bool },
    Trap,
    Return,
}

#[derive(Clone, Debug)]
struct ExitBlockFacts {
    steps: Vec<BlockStep>,
    successors: Vec<usize>,
}

#[derive(Clone, Debug)]
struct ForwardedParamUse {
    callee: u64,
    caller_slot: u8,
    callee_slot: u8,
}

#[derive(Clone, Debug)]
struct LocalSummaryFacts {
    arch: Architecture,
    abi_reg_names: Vec<&'static str>,
    entry_block: usize,
    exit_blocks: Vec<ExitBlockFacts>,
    abi_reads: AbiReads,
    fp_abi_reads: AbiReads,
    fp_reg_count: usize,
    exportable: bool,
    forwarded_edges: Vec<ForwardedParamUse>,
    ptr_forwarded_edges: Vec<ForwardedParamUse>,
    callsite_written_regs: Vec<(u64, u16)>,
    callsite_stack_args: Vec<(u64, Vec<(i64, u16)>)>,
    callsite_ptr_mask: Vec<(u64, u64)>,
    local_ptr_mask: u64,
    local_int_only_mask: u64,
    local_param_widths: Vec<u16>,
    sret_x8: bool,
    variadic: bool,
    known_noreturn: bool,
    truncated: bool,
    local_returns_value: bool,
    local_return_reg: String,
    local_return_bits: u16,
    tail_callees: Vec<u64>,
    stack_args: Vec<(i64, u16)>,
    stack_delta: i32,
    preserved_regs: Vec<String>,
    proto_arity: Option<u8>,
    proto_variadic: bool,
    proto_returns_value: Option<bool>,
    proto_return_bits: Option<u16>,
    proto_return_type: Option<String>,
    proto_param_types: Vec<String>,
    proto_param_ptr_mask: u64,
    proto_param_widths: Vec<u16>,
}

fn is_stub_section(analysis: &Analysis, va: u64) -> bool {
    analysis.layout.section(va).is_some_and(|section| {
        section.name.contains("stubs")
            || section.name.starts_with(".plt")
            || section.name == ".init"
            || section.name == ".fini"
    })
}

fn canonical_param_slot(arch: Architecture, registers: &[&str], name: &str) -> Option<usize> {
    let low = name.to_ascii_lowercase();
    if let Some(pos) = registers.iter().position(|r| r.eq_ignore_ascii_case(&low)) {
        return Some(pos);
    }
    let mapped = match arch {
        Architecture::X86_64 => match low.as_str() {
            "edi" | "di" | "dil" => Some("rdi"),
            "esi" | "si" | "sil" => Some("rsi"),
            "edx" | "dx" | "dl" => Some("rdx"),
            "ecx" | "cx" | "cl" => Some("rcx"),
            "r8d" | "r8w" | "r8b" => Some("r8"),
            "r9d" | "r9w" | "r9b" => Some("r9"),
            _ => None,
        },
        Architecture::Arm64 => match low.strip_prefix('w') {
            Some(rest) if rest.chars().all(|c| c.is_ascii_digit()) => {
                return registers
                    .iter()
                    .position(|r| r.strip_prefix('x') == Some(rest));
            }
            _ => None,
        },
        _ => None,
    };
    mapped.and_then(|canon| registers.iter().position(|r| *r == canon))
}

fn is_return_reg_for_arch(arch: Architecture, name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    match arch {
        Architecture::X86_64 | Architecture::X86 => {
            matches!(low.as_str(), "rax" | "eax" | "ax" | "al")
        }
        Architecture::Arm64 => matches!(low.as_str(), "x0" | "w0"),
        Architecture::Arm | Architecture::Thumb => matches!(low.as_str(), "r0"),
        Architecture::RiscV64 | Architecture::RiscV32 => matches!(low.as_str(), "a0" | "x10"),
        Architecture::Mips32 | Architecture::Mips64 => matches!(low.as_str(), "v0" | "$v0"),
        _ => matches!(low.as_str(), "r0" | "x0" | "eax" | "rax" | "a0" | "v0"),
    }
}

fn is_callee_saved_reg(arch: Architecture, name: &str) -> bool {
    let low = name.to_ascii_lowercase();
    match arch {
        Architecture::X86_64 => {
            matches!(low.as_str(), "rbx" | "rbp" | "r12" | "r13" | "r14" | "r15")
        }
        Architecture::X86 => matches!(low.as_str(), "ebx" | "ebp" | "esi" | "edi"),
        Architecture::Arm64 => matches!(
            low.as_str(),
            "x19"
                | "x20"
                | "x21"
                | "x22"
                | "x23"
                | "x24"
                | "x25"
                | "x26"
                | "x27"
                | "x28"
                | "x29"
                | "x30"
        ),
        Architecture::Arm | Architecture::Thumb => {
            matches!(
                low.as_str(),
                "r4" | "r5" | "r6" | "r7" | "r8" | "r9" | "r10" | "r11" | "lr"
            )
        }
        _ => false,
    }
}

fn canonical_reg_key(arch: Architecture, v: &VarNode) -> (Space, u64) {
    if v.space != Space::Register {
        return (v.space, v.offset);
    }
    let Some(name) = v.name.as_deref() else {
        return (v.space, v.offset);
    };
    let low = name.to_ascii_lowercase();
    let canon: std::borrow::Cow<'_, str> = match arch {
        Architecture::Arm64 => std::borrow::Cow::Owned(zeus_ir::arm64::canonical_register(&low)),
        Architecture::Mips32 | Architecture::Mips64 => {
            std::borrow::Cow::Borrowed(low.strip_prefix('$').unwrap_or(&low))
        }
        Architecture::X86_64 => std::borrow::Cow::Borrowed(match low.as_str() {
            "eax" | "ax" | "al" | "ah" => "rax",
            "ebx" | "bx" | "bl" | "bh" => "rbx",
            "ecx" | "cx" | "cl" | "ch" => "rcx",
            "edx" | "dx" | "dl" | "dh" => "rdx",
            "esi" | "si" | "sil" => "rsi",
            "edi" | "di" | "dil" => "rdi",
            "ebp" | "bp" | "bpl" => "rbp",
            "esp" | "sp" | "spl" => "rsp",
            "r8d" | "r8w" | "r8b" => "r8",
            "r9d" | "r9w" | "r9b" => "r9",
            "r10d" | "r10w" | "r10b" => "r10",
            "r11d" | "r11w" | "r11b" => "r11",
            "r12d" | "r12w" | "r12b" => "r12",
            "r13d" | "r13w" | "r13b" => "r13",
            "r14d" | "r14w" | "r14b" => "r14",
            "r15d" | "r15w" | "r15b" => "r15",
            other => other,
        }),
        Architecture::X86 => std::borrow::Cow::Borrowed(match low.as_str() {
            "ax" | "al" | "ah" => "eax",
            "bx" | "bl" | "bh" => "ebx",
            "cx" | "cl" | "ch" => "ecx",
            "dx" | "dl" | "dh" => "edx",
            "si" | "sil" => "esi",
            "di" | "dil" => "edi",
            "bp" | "bpl" => "ebp",
            "sp" | "spl" => "esp",
            other => other,
        }),
        _ => std::borrow::Cow::Borrowed(low.as_str()),
    };
    (Space::Register, VarNode::reg(canon.as_ref(), 8).offset)
}

#[allow(clippy::too_many_arguments)]
fn infer_param_derefs_and_forwards(
    analysis: &Analysis,
    library: &TypeLibrary,
    zir: &ZirFunction,
    arch: Architecture,
    registers: &[&str],
    widths_out: &mut [u16],
    ptr_mask_out: &mut u64,
    int_only_mask_out: &mut u64,
    forwarded_out: &mut Vec<ForwardedParamUse>,
    ptr_forwarded_out: &mut Vec<ForwardedParamUse>,
) {
    type TrackedMap = HashMap<(Space, u64), (usize, bool)>;
    let nregs = registers.len().min(widths_out.len()).min(64);
    let ptr_bytes = (arch.bits() / 8).clamp(4, 8) as u16;
    let nblocks = zir.blocks.len();
    let mut tracked_in: Vec<Option<TrackedMap>> = vec![None; nblocks];
    let mut tracked_out: Vec<Option<TrackedMap>> = vec![None; nblocks];
    let mut entry_map: TrackedMap = HashMap::new();
    for (slot, &rname) in registers[..nregs].iter().enumerate() {
        let rv = VarNode::reg(rname, 8);
        entry_map.insert((rv.space, rv.offset), (slot, false));
    }
    if zir.entry < nblocks {
        tracked_in[zir.entry] = Some(entry_map);
    }
    let fp_name = match arch {
        Architecture::X86_64 => Some("rbp"),
        Architecture::X86 => Some("ebp"),
        Architecture::Arm64 => Some("x29"),
        Architecture::Arm => Some("r11"),
        Architecture::Thumb => Some("r7"),
        Architecture::RiscV64 | Architecture::RiscV32 => Some("s0"),
        Architecture::Mips32 | Architecture::Mips64 => Some("fp"),
        _ => None,
    };
    let fp_offset = fp_name.map(|n| VarNode::reg(n, 8).offset);
    let is_fp_reg = |v: &VarNode| -> bool {
        v.space == Space::Register
            && fp_offset.is_some_and(|off| canonical_reg_key(arch, v).1 == off)
    };
    let stack_slot_of = |addr: &VarNode, fp_temps: &HashMap<(Space, u64), u64>| -> Option<u64> {
        if addr.space == Space::Stack {
            Some(addr.offset)
        } else if addr.space == Space::Temp {
            fp_temps.get(&(addr.space, addr.offset)).copied()
        } else {
            None
        }
    };
    let max_iters = if nblocks <= 128 { 4 } else { 1 };
    let resolve_slot = |v: &VarNode, map: &TrackedMap| -> Option<usize> {
        map.get(&canonical_reg_key(arch, v)).map(|&(slot, _)| slot)
    };

    let mut process_block = |bi: usize,
                             block: &zeus_ir::ZirBlock,
                             tracked: &mut TrackedMap,
                             record: bool| {
        let mut fp_temps: HashMap<(Space, u64), u64> = HashMap::new();
        for insn in &block.insns {
            if record && bi == zir.entry {
                for inp in &insn.inputs {
                    if inp.space == Space::Register
                        && let Some(name) = inp.name.as_deref()
                        && let Some(slot) = canonical_param_slot(arch, &registers[..nregs], name)
                        && widths_out[slot] == 0
                    {
                        widths_out[slot] = inp.size.clamp(1, 8);
                    }
                }
            }

            if record {
                for inp in &insn.inputs {
                    if let Some(&(slot, _)) = tracked.get(&canonical_reg_key(arch, inp))
                        && slot < nregs
                    {
                        let is_sub_ptr_read =
                            ptr_bytes == 8 && inp.space == Space::Register && inp.size < ptr_bytes;
                        let is_int_only_op = matches!(
                            insn.op,
                            Op::Shl
                                | Op::LShr
                                | Op::AShr
                                | Op::Or
                                | Op::Xor
                                | Op::UDiv
                                | Op::SDiv
                                | Op::URem
                                | Op::SRem
                        ) || (insn.op == Op::And
                            && insn.inputs.get(1).is_some_and(|rhs| {
                                rhs.space == Space::Constant && rhs.offset <= 0xFFFF
                            }));
                        let is_deref_base = matches!(insn.op, Op::Load | Op::Store | Op::Atomic(_))
                            && insn.inputs.first() == Some(inp);
                        if !is_deref_base && (is_sub_ptr_read || is_int_only_op) {
                            *int_only_mask_out |= 1u64 << slot;
                        }
                    }
                }
            }

            if record
                && matches!(insn.op, Op::Load | Op::Store | Op::Atomic(_))
                && let Some(ptr) = insn.inputs.first()
                && let Some(slot) = resolve_slot(ptr, tracked)
                && slot < nregs
                && (*int_only_mask_out & (1u64 << slot)) == 0
            {
                *ptr_mask_out |= 1u64 << slot;
                widths_out[slot] = ptr_bytes;
            }

            if insn.op == Op::Call {
                if record && let Some(target) = call_target(insn) {
                    let callee_proto = lookup_proto(analysis, library, target);
                    for (cslot, &creg) in registers[..nregs].iter().enumerate() {
                        let probe = VarNode::reg(creg, 8);
                        if let Some(&(caller_slot, moved)) =
                            tracked.get(&(probe.space, probe.offset))
                            && caller_slot < nregs
                        {
                            let proto_says_ptr = callee_proto.is_some_and(|sig| {
                                sig.params
                                    .get(cslot)
                                    .is_some_and(|(_, pty)| matches!(pty, TypeKind::Pointer(_)))
                            });
                            if proto_says_ptr && (*int_only_mask_out & (1u64 << caller_slot)) == 0 {
                                *ptr_mask_out |= 1u64 << caller_slot;
                                widths_out[caller_slot] = ptr_bytes;
                            }
                            if moved || proto_says_ptr || callee_proto.is_none() {
                                ptr_forwarded_out.push(ForwardedParamUse {
                                    callee: target,
                                    caller_slot: caller_slot as u8,
                                    callee_slot: cslot as u8,
                                });
                            }
                            if moved {
                                forwarded_out.push(ForwardedParamUse {
                                    callee: target,
                                    caller_slot: caller_slot as u8,
                                    callee_slot: cslot as u8,
                                });
                            }
                        }
                    }
                }
                // Preserve stack slots across calls; drop register mappings.
                tracked.retain(|&(sp, _), _| sp != Space::Register);
                continue;
            }
            if insn.op == Op::CallInd {
                tracked.retain(|&(sp, _), _| sp != Space::Register);
                continue;
            }

            if insn.op == Op::Store
                && insn.inputs.len() >= 2
                && let Some(slot_off) = stack_slot_of(&insn.inputs[0], &fp_temps)
            {
                if let Some(slot) = resolve_slot(&insn.inputs[1], tracked) {
                    tracked.insert((Space::Stack, slot_off), (slot, true));
                } else {
                    tracked.remove(&(Space::Stack, slot_off));
                }
                continue;
            }

            if let Some(out) = &insn.output {
                if is_fp_reg(out) {
                    fp_temps.clear();
                    tracked.retain(|&(sp, _), _| sp != Space::Stack);
                } else {
                    let next_fp_off = match insn.op {
                        Op::Copy if insn.inputs.len() == 1 => {
                            if is_fp_reg(&insn.inputs[0]) {
                                Some(0)
                            } else {
                                fp_temps
                                    .get(&(insn.inputs[0].space, insn.inputs[0].offset))
                                    .copied()
                            }
                        }
                        Op::Add if insn.inputs.len() >= 2 => {
                            if is_fp_reg(&insn.inputs[0]) && insn.inputs[1].space == Space::Constant
                            {
                                Some(insn.inputs[1].offset)
                            } else if is_fp_reg(&insn.inputs[1])
                                && insn.inputs[0].space == Space::Constant
                            {
                                Some(insn.inputs[0].offset)
                            } else {
                                None
                            }
                        }
                        Op::Sub
                            if insn.inputs.len() >= 2
                                && is_fp_reg(&insn.inputs[0])
                                && insn.inputs[1].space == Space::Constant =>
                        {
                            Some(0u64.wrapping_sub(insn.inputs[1].offset))
                        }
                        _ => None,
                    };
                    if let Some(off) = next_fp_off
                        && out.space == Space::Temp
                    {
                        fp_temps.insert((out.space, out.offset), off);
                    } else {
                        fp_temps.remove(&(out.space, out.offset));
                    }
                }

                let propagated = match insn.op {
                    Op::Copy if insn.inputs.len() == 1 => tracked
                        .get(&canonical_reg_key(arch, &insn.inputs[0]))
                        .copied(),
                    Op::Load
                        if insn.inputs.len() == 1
                            && let Some(slot_off) = stack_slot_of(&insn.inputs[0], &fp_temps) =>
                    {
                        tracked.get(&(Space::Stack, slot_off)).copied()
                    }
                    Op::Add | Op::Sub
                        if insn.inputs.len() >= 2
                            && insn.inputs[0].size == ptr_bytes
                            && insn.inputs[1].space == Space::Constant =>
                    {
                        tracked
                            .get(&canonical_reg_key(arch, &insn.inputs[0]))
                            .copied()
                    }
                    _ => None,
                };
                let out_key = canonical_reg_key(arch, out);
                if let Some((slot, _)) = propagated {
                    tracked.insert(out_key, (slot, true));
                } else {
                    tracked.remove(&out_key);
                }
            }
        }
    };

    for iter in 0..max_iters {
        let is_last = iter + 1 == max_iters;
        let mut changed = false;
        for (bi, block) in zir.blocks.iter().enumerate() {
            let mut tracked = if bi == zir.entry {
                tracked_in[bi].clone().unwrap_or_default()
            } else {
                let mut merged: Option<TrackedMap> = None;
                for &pred in &block.predecessors {
                    if let Some(pmap) = tracked_out.get(pred).and_then(Option::as_ref) {
                        match &mut merged {
                            None => merged = Some(pmap.clone()),
                            Some(cur) => {
                                cur.retain(|k, v| {
                                    if let Some(pv) = pmap.get(k)
                                        && pv.0 == v.0
                                    {
                                        v.1 |= pv.1;
                                        true
                                    } else {
                                        false
                                    }
                                });
                            }
                        }
                    }
                }
                let next_in = merged.unwrap_or_default();
                if tracked_in[bi].as_ref() != Some(&next_in) {
                    tracked_in[bi] = Some(next_in.clone());
                    changed = true;
                }
                next_in
            };
            process_block(bi, block, &mut tracked, is_last);
            if tracked_out[bi].as_ref() != Some(&tracked) {
                tracked_out[bi] = Some(tracked);
                changed = true;
            }
        }
        if !changed && !is_last {
            // Run one final pass to record derefs/forwards with converged maps.
            for (bi, block) in zir.blocks.iter().enumerate() {
                let mut tracked = tracked_in[bi].clone().unwrap_or_default();
                process_block(bi, block, &mut tracked, true);
            }
            break;
        }
    }
}

fn type_kind_bytes(ty: &TypeKind, ptr_bytes: u16) -> u16 {
    match ty {
        TypeKind::Void => 0,
        TypeKind::Bool => 1,
        TypeKind::Pointer(_) => ptr_bytes,
        TypeKind::Int { bits, .. } | TypeKind::Float { bits } => ((*bits).max(8) / 8).clamp(1, 16),
        TypeKind::Array { elem, len } => {
            type_kind_bytes(elem, ptr_bytes).saturating_mul((*len).min(64) as u16)
        }
        TypeKind::Named(_)
        | TypeKind::Struct { .. }
        | TypeKind::Union { .. }
        | TypeKind::Enum { .. }
        | TypeKind::Function(_) => ptr_bytes,
    }
}

fn lookup_proto<'a>(
    analysis: &Analysis,
    library: &'a TypeLibrary,
    va: u64,
) -> Option<&'a zeus_types::FunctionSignature> {
    if let Some(name) = analysis
        .display_name(va)
        .or_else(|| analysis.layout.elf_got_imports.get(&va).map(String::as_str))
        .or_else(|| crate::ssa_decompile::resolve_single_jump_thunk_symbol(analysis, va))
    {
        let clean = name.split('@').next().unwrap_or(name);
        let clean = clean
            .strip_prefix("__imp_")
            .or_else(|| clean.strip_prefix("imp."))
            .unwrap_or(clean);
        if let Some(sig) = library.get_function_with_builtins(clean) {
            return Some(sig);
        }
        if let Some(base) = clean.strip_prefix('_')
            && let Some(sig) = library.get_function_with_builtins(base)
        {
            return Some(sig);
        }
    }
    None
}

fn extract_local_facts(
    analysis: &Analysis,
    func: &Function,
    library: &TypeLibrary,
) -> LocalSummaryFacts {
    extract_local_facts_inner(analysis, func, library, None, MAX_INTERPROC_LOCAL_INSNS, 0)
}

fn extract_local_facts_inner(
    analysis: &Analysis,
    func: &Function,
    library: &TypeLibrary,
    pre_zir: Option<(&ZirFunction, bool)>,
    local_budget: usize,
    retry_budget: usize,
) -> LocalSummaryFacts {
    let arch = analysis.layout.architecture_at(func.start);
    let conv = default_convention(arch, analysis.layout.format);
    let abi_reg_names = param_registers(conv).to_vec();
    let fp_reg_names = floating_registers(conv);
    let fp_reg_count = fp_reg_names.len().min(8);
    let ptr_bytes = u16::from(arch.bits() / 8).max(4);

    let name = analysis
        .display_name(func.start)
        .unwrap_or(func.name.as_str());
    let known_noreturn =
        analysis.noreturn_functions.contains(&func.start) || is_known_noreturn_name(name);

    let proto = lookup_proto(analysis, library, func.start);
    let mut proto_param_types = Vec::new();
    let mut proto_param_widths = Vec::new();
    let mut proto_param_ptr_mask = 0u64;
    let mut proto_arity = None;
    let mut proto_variadic = false;
    let mut proto_returns_value = None;
    let mut proto_return_bits = None;
    let mut proto_return_type = None;

    if let Some(sig) = proto {
        proto_arity = u8::try_from(sig.params.len()).ok();
        proto_variadic = sig.variadic;
        for (i, (_pname, pty)) in sig.params.iter().enumerate() {
            let formatted =
                crate::tokens::format_type_fact(&zeus_types::TypeFact::Concrete(pty.clone()))
                    .unwrap_or_else(|| "uint64_t".into());
            proto_param_types.push(formatted);
            proto_param_widths.push(type_kind_bytes(pty, ptr_bytes));
            if i < 64 && matches!(pty, TypeKind::Pointer(_)) {
                proto_param_ptr_mask |= 1u64 << i;
            }
        }
        let is_void = *sig.return_type == TypeKind::Void;
        proto_returns_value = Some(!is_void);
        proto_return_bits = Some(if is_void {
            0
        } else {
            type_kind_bytes(&sig.return_type, ptr_bytes).saturating_mul(8)
        });
        proto_return_type = Some(
            crate::tokens::format_type_fact(&zeus_types::TypeFact::Concrete(
                (*sig.return_type).clone(),
            ))
            .unwrap_or_else(|| {
                if is_void {
                    "void".into()
                } else {
                    "uint64_t".into()
                }
            }),
        );
    }

    let (mut owned_zir, truncated);
    let zir: &ZirFunction = if let Some((pre, pre_trunc)) = pre_zir {
        truncated = pre_trunc;
        pre
    } else {
        let local_budget = local_budget.max(1);
        let body = match analysis.function_body(func, local_budget) {
            Ok(b) => b,
            Err(_) if retry_budget > local_budget => {
                match analysis.function_body(func, retry_budget) {
                    Ok(b) => b,
                    Err(_) => {
                        return LocalSummaryFacts {
                            arch,
                            abi_reg_names,
                            entry_block: 0,
                            exit_blocks: Vec::new(),
                            abi_reads: AbiReads::default(),
                            fp_abi_reads: AbiReads::default(),
                            fp_reg_count,
                            exportable: false,
                            forwarded_edges: Vec::new(),
                            ptr_forwarded_edges: Vec::new(),
                            callsite_written_regs: Vec::new(),
                            callsite_stack_args: Vec::new(),
                            callsite_ptr_mask: Vec::new(),
                            local_ptr_mask: proto_param_ptr_mask,
                            local_int_only_mask: 0,
                            local_param_widths: proto_param_widths.clone(),
                            sret_x8: false,
                            variadic: proto_variadic,
                            known_noreturn,
                            truncated: true,
                            local_returns_value: proto_returns_value.unwrap_or(false),
                            local_return_reg: String::new(),
                            local_return_bits: proto_return_bits.unwrap_or(0),
                            tail_callees: Vec::new(),
                            stack_args: Vec::new(),
                            stack_delta: 0,
                            preserved_regs: Vec::new(),
                            proto_arity,
                            proto_variadic,
                            proto_returns_value,
                            proto_return_bits,
                            proto_return_type,
                            proto_param_types,
                            proto_param_ptr_mask,
                            proto_param_widths,
                        };
                    }
                }
            }
            Err(_) => {
                return LocalSummaryFacts {
                    arch,
                    abi_reg_names,
                    entry_block: 0,
                    exit_blocks: Vec::new(),
                    abi_reads: AbiReads::default(),
                    fp_abi_reads: AbiReads::default(),
                    fp_reg_count,
                    exportable: false,
                    forwarded_edges: Vec::new(),
                    ptr_forwarded_edges: Vec::new(),
                    callsite_written_regs: Vec::new(),
                    callsite_stack_args: Vec::new(),
                    callsite_ptr_mask: Vec::new(),
                    local_ptr_mask: proto_param_ptr_mask,
                    local_int_only_mask: 0,
                    local_param_widths: proto_param_widths.clone(),
                    sret_x8: false,
                    variadic: proto_variadic,
                    known_noreturn,
                    truncated: true,
                    local_returns_value: proto_returns_value.unwrap_or(false),
                    local_return_reg: String::new(),
                    local_return_bits: proto_return_bits.unwrap_or(0),
                    tail_callees: Vec::new(),
                    stack_args: Vec::new(),
                    stack_delta: 0,
                    preserved_regs: Vec::new(),
                    proto_arity,
                    proto_variadic,
                    proto_returns_value,
                    proto_return_bits,
                    proto_return_type,
                    proto_param_types,
                    proto_param_ptr_mask,
                    proto_param_widths,
                };
            }
        };
        if arch == zeus_core::arch::Architecture::Wasm
            && body.instructions.iter().all(|ins| ins.sleigh.is_none())
        {
            truncated = body.instructions.len() >= local_budget
                || body
                    .instructions
                    .last()
                    .is_none_or(|ins| ins.mnemonic != "end");
            let default_wasm = zeus_core::arch::WasmModuleInfo::default();
            let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
            owned_zir =
                zeus_ir::lift_wasm_function(&func.name, func.start, &body.instructions, wasm);
        } else {
            truncated = body.instructions.len() >= local_budget;
            let native_blocks = body.graph.native_blocks(&body.instructions);
            owned_zir = if matches!(
                arch,
                zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
            ) {
                let frame_info =
                    crate::native_abi::collect_x86_call_frame_info(analysis, &native_blocks);
                zeus_ir::lift_blocks_with_call_deltas(
                    &func.name,
                    arch,
                    &native_blocks,
                    &[],
                    &frame_info.deltas,
                    &frame_info.noreturn,
                )
            } else {
                lift_blocks(&func.name, arch, &native_blocks)
            };
            crate::native_abi::fold_x86_pic_thunk_calls(analysis, &mut owned_zir);
        }
        &owned_zir
    };
    let sret_x8 = function_reads_live_in_x8(zir);
    let abi_reads = AbiReads::collect(zir, &abi_reg_names);
    let fp_abi_reads = if fp_reg_names.is_empty() {
        AbiReads::default()
    } else {
        AbiReads::collect(zir, fp_reg_names)
    };

    let mut local_param_widths = vec![0u16; abi_reg_names.len().min(16)];
    let mut local_ptr_mask = 0u64;
    let mut local_int_only_mask = 0u64;
    let mut forwarded_edges = Vec::new();
    let mut ptr_forwarded_edges = Vec::new();
    infer_param_derefs_and_forwards(
        analysis,
        library,
        zir,
        arch,
        &abi_reg_names,
        &mut local_param_widths,
        &mut local_ptr_mask,
        &mut local_int_only_mask,
        &mut forwarded_edges,
        &mut ptr_forwarded_edges,
    );

    let mut exit_blocks = Vec::with_capacity(zir.blocks.len());
    let mut callsite_written_regs: Vec<(u64, u16)> = Vec::new();
    let mut callsite_stack_args: Vec<(u64, Vec<(i64, u16)>)> = Vec::new();
    let mut callsite_ptr_mask: Vec<(u64, u64)> = Vec::new();
    let (cs_stack_base, cs_ret_addr) = match conv {
        zeus_types::CallingConvention::Win64 => (40i64, 8i64),
        zeus_types::CallingConvention::SysVAmd64 | zeus_types::CallingConvention::SwiftX64 => {
            (8i64, 8i64)
        }
        zeus_types::CallingConvention::MipsO32 => (16i64, 0i64),
        _ => (0i64, 0i64),
    };
    let n_abi_regs = abi_reg_names.len().min(15);
    let mut local_returns_value = false;
    let mut local_return_reg = String::new();
    let mut local_return_bits = 0u16;
    let mut tail_callees = Vec::new();
    let mut preserved_set = BTreeSet::new();
    let mut stack_delta = 0i32;

    for (bi, block) in zir.blocks.iter().enumerate() {
        let mut steps = Vec::new();
        let mut wrote_ret_reg: Option<(String, u16)> = None;
        let mut written_mask: u16 = 0;
        let mut ptr_arg_mask: u64 = 0;
        let mut pending_stack_stores: BTreeMap<i64, u16> = BTreeMap::new();
        for (idx, insn) in block.insns.iter().enumerate() {
            if bi == zir.entry
                && insn.op == Op::Store
                && insn.inputs.len() >= 2
                && insn.inputs[0].space == Space::Stack
                && (insn.inputs[0].offset as i64) < 0
                && insn.inputs[1].space == Space::Register
                && let Some(rname) = insn.inputs[1].name.as_deref()
                && is_callee_saved_reg(arch, rname)
            {
                preserved_set.insert(rname.to_ascii_lowercase());
            }
            if insn.op == Op::Store
                && let [ptr, val] = insn.inputs.as_slice()
                && ptr.space == Space::Stack
                && matches!(val.size, 1 | 2 | 4 | 8)
            {
                pending_stack_stores.insert(ptr.offset as i64, val.size);
            }

            if let Some(out) = &insn.output
                && out.space == Space::Register
                && let Some(rname) = out.name.as_deref()
            {
                if is_return_reg_for_arch(arch, rname) {
                    let bits = out.size.clamp(1, 8) * 8;
                    wrote_ret_reg = Some((rname.to_ascii_lowercase(), bits));
                }
                if let Some(slot) = canonical_param_slot(arch, &abi_reg_names[..n_abi_regs], rname)
                {
                    written_mask |= 1u16 << slot;
                    let is_ptr = insn.note.as_deref() == Some("addr_of")
                        || (insn.op == Op::Copy
                            && insn.inputs.len() == 1
                            && insn.inputs[0].space == Space::Stack)
                        || (insn.op == Op::Copy
                            && insn.inputs.len() == 1
                            && insn.inputs[0].space == Space::Register
                            && insn.inputs[0].name.as_deref().is_some_and(|src_n| {
                                canonical_param_slot(arch, &abi_reg_names[..n_abi_regs], src_n)
                                    .is_some_and(|s| (local_ptr_mask & (1u64 << s)) != 0)
                            }));
                    if is_ptr {
                        ptr_arg_mask |= 1u64 << slot;
                    } else {
                        ptr_arg_mask &= !(1u64 << slot);
                    }
                }
            }

            match insn.op {
                Op::Call => {
                    let target = call_target(insn);
                    let is_tail = insn.note.as_deref() == Some("tail call");
                    if let Some(t) = target {
                        if is_tail {
                            tail_callees.push(t);
                        }
                        if written_mask != 0 {
                            callsite_written_regs.push((t, written_mask));
                        }
                        callsite_ptr_mask.push((t, ptr_arg_mask));
                        if cs_stack_base > 0
                            && let Some(sp_off) = insn
                                .note
                                .as_deref()
                                .and_then(|n| n.strip_prefix("call_sp:"))
                                .and_then(|s| s.parse::<i64>().ok())
                        {
                            let mut slots = Vec::new();
                            for k in 0..8i64 {
                                let off = sp_off.saturating_add(k * 8);
                                let Some(&sz) = pending_stack_stores.get(&off) else {
                                    break;
                                };
                                slots.push((cs_stack_base + (k * 8) - cs_ret_addr + 8, sz));
                            }
                            if !slots.is_empty() {
                                callsite_stack_args.push((t, slots));
                            }
                        }
                    }
                    written_mask = 0;
                    ptr_arg_mask = 0;
                    pending_stack_stores.clear();
                    // A direct call defines return registers conceptually (if non-void).
                    wrote_ret_reg = None;
                    steps.push(BlockStep::Call { target, is_tail });
                }
                Op::CallInd => {
                    written_mask = 0;
                    ptr_arg_mask = 0;
                    pending_stack_stores.clear();
                    wrote_ret_reg = None;
                    steps.push(BlockStep::Call {
                        target: None,
                        is_tail: insn.note.as_deref() == Some("tail call"),
                    });
                }
                Op::X86InvalidOpcode => {
                    steps.push(BlockStep::Trap);
                }
                Op::Return => {
                    steps.push(BlockStep::Return);
                    if let Some(note) = insn.note.as_deref()
                        && let Some(rest) = note.strip_prefix("ret_pop:")
                        && let Ok(delta) = rest.trim().parse::<i32>()
                    {
                        stack_delta = delta;
                    }
                    let is_tail_ret = idx > 0
                        && block.insns[idx - 1].op == Op::Call
                        && block.insns[idx - 1].note.as_deref() == Some("tail call");
                    if !is_tail_ret && let Some((ref rname, bits)) = wrote_ret_reg {
                        local_returns_value = true;
                        if bits >= local_return_bits {
                            local_return_bits = bits;
                            local_return_reg = rname.clone();
                        }
                    }
                }
                _ => {}
            }
        }
        exit_blocks.push(ExitBlockFacts {
            steps,
            successors: block.successors.clone(),
        });
    }

    let stack_args: Vec<(i64, u16)> = entry_stack_arguments(zir, conv).into_iter().collect();
    if local_return_reg.is_empty() && !zir.blocks.is_empty() {
        for block in &zir.blocks {
            if let Some(ret) = block.insns.iter().rev().find(|i| i.op == Op::Return)
                && let Some(inp) = ret.inputs.first()
                && inp.space == Space::Register
                && let Some(rname) = inp.name.as_deref()
            {
                local_returns_value = true;
                local_return_reg = rname.to_ascii_lowercase();
                local_return_bits = inp.size.clamp(1, 8) * 8;
                break;
            }
        }
    }

    let detected_variadic =
        crate::call_graph::detect_variadic_prologue(zir, &abi_reg_names, analysis.layout.format);
    if proto_arity.is_none()
        && let Some(k) = detected_variadic
    {
        proto_arity = u8::try_from(k).ok();
    }

    LocalSummaryFacts {
        arch,
        abi_reg_names,
        entry_block: zir.entry,
        exit_blocks,
        abi_reads,
        fp_abi_reads,
        fp_reg_count,
        exportable: true,
        forwarded_edges,
        ptr_forwarded_edges,
        callsite_written_regs,
        callsite_stack_args,
        callsite_ptr_mask,
        local_ptr_mask,
        local_int_only_mask,
        local_param_widths,
        sret_x8,
        variadic: proto_variadic || detected_variadic.is_some(),
        known_noreturn,
        truncated,
        local_returns_value,
        local_return_reg,
        local_return_bits,
        tail_callees,
        stack_args,
        stack_delta,
        preserved_regs: preserved_set.into_iter().collect(),
        proto_arity,
        proto_variadic,
        proto_returns_value,
        proto_return_bits,
        proto_return_type,
        proto_param_types,
        proto_param_ptr_mask,
        proto_param_widths,
    }
}

fn eval_local_noreturn(facts: &LocalSummaryFacts, noreturn: &HashSet<u64>) -> bool {
    if facts.known_noreturn {
        return true;
    }
    if facts.truncated
        || facts.exit_blocks.is_empty()
        || facts.entry_block >= facts.exit_blocks.len()
    {
        return false;
    }
    let mut visited = vec![false; facts.exit_blocks.len()];
    let mut stack = vec![facts.entry_block];
    visited[facts.entry_block] = true;
    let mut saw_sink = false;
    while let Some(bid) = stack.pop() {
        let block = &facts.exit_blocks[bid];
        let mut terminates_early = false;
        for (idx, step) in block.steps.iter().enumerate() {
            match *step {
                BlockStep::Call { target, is_tail } => {
                    if let Some(t) = target
                        && noreturn.contains(&t)
                    {
                        saw_sink = true;
                        terminates_early = true;
                        break;
                    }
                    if is_tail {
                        return false;
                    }
                }
                BlockStep::Trap => {
                    saw_sink = true;
                    terminates_early = true;
                    break;
                }
                BlockStep::Return => {
                    let after_noreturn_tail = idx > 0
                        && matches!(
                            block.steps[idx - 1],
                            BlockStep::Call {
                                target: Some(t),
                                is_tail: true,
                            } if noreturn.contains(&t)
                        );
                    if !after_noreturn_tail {
                        return false;
                    }
                }
            }
        }
        if !terminates_early {
            for &succ in &block.successors {
                if succ < facts.exit_blocks.len() && !visited[succ] {
                    visited[succ] = true;
                    stack.push(succ);
                }
            }
        }
    }
    saw_sink
}

/// Iterative Tarjan SCC ordering over directed graph `nodes`.
/// Returns components in reverse topological (callee-before-caller) order!
fn iterative_tarjan_sccs(nodes: &[u64], edges: &HashMap<u64, Vec<u64>>) -> Vec<Vec<u64>> {
    let mut index_of: HashMap<u64, usize> = HashMap::with_capacity(nodes.len());
    for (i, &va) in nodes.iter().enumerate() {
        index_of.insert(va, i);
    }

    let n = nodes.len();
    let mut indices: Vec<Option<usize>> = vec![None; n];
    let mut lowlink: Vec<usize> = vec![0; n];
    let mut on_stack: Vec<bool> = vec![false; n];
    let mut tarjan_stack: Vec<usize> = Vec::new();
    let mut next_index = 0usize;
    let mut sccs: Vec<Vec<u64>> = Vec::new();

    // Iterative call-frame stack: `(node_idx, next_edge_pos)`.
    let adj: Vec<Vec<usize>> = nodes
        .iter()
        .map(|va| {
            edges
                .get(va)
                .map(|nbrs| {
                    nbrs.iter()
                        .filter_map(|t| index_of.get(t).copied())
                        .collect()
                })
                .unwrap_or_default()
        })
        .collect();

    let mut dfs_stack: Vec<(usize, usize)> = Vec::new();

    for start in 0..n {
        if indices[start].is_some() {
            continue;
        }
        indices[start] = Some(next_index);
        lowlink[start] = next_index;
        next_index += 1;
        tarjan_stack.push(start);
        on_stack[start] = true;
        dfs_stack.push((start, 0));

        while let Some((v, ei)) = dfs_stack.last_mut() {
            let v_idx = *v;
            if *ei < adj[v_idx].len() {
                let w = adj[v_idx][*ei];
                *ei += 1;
                if indices[w].is_none() {
                    indices[w] = Some(next_index);
                    lowlink[w] = next_index;
                    next_index += 1;
                    tarjan_stack.push(w);
                    on_stack[w] = true;
                    dfs_stack.push((w, 0));
                } else if on_stack[w] {
                    lowlink[v_idx] = lowlink[v_idx].min(indices[w].unwrap());
                }
            } else {
                let (v_done, _) = dfs_stack.pop().unwrap();
                if let Some(&(parent, _)) = dfs_stack.last() {
                    lowlink[parent] = lowlink[parent].min(lowlink[v_done]);
                }
                if lowlink[v_done] == indices[v_done].unwrap() {
                    let mut comp = Vec::new();
                    while let Some(w) = tarjan_stack.pop() {
                        on_stack[w] = false;
                        comp.push(nodes[w]);
                        if w == v_done {
                            break;
                        }
                    }
                    sccs.push(comp);
                }
            }
        }
    }

    sccs
}

fn default_c_type_for_param(width: u16, is_ptr: bool) -> String {
    if is_ptr {
        return "void *".into();
    }
    match width {
        1 => "uint8_t".into(),
        2 => "uint16_t".into(),
        4 => "uint32_t".into(),
        _ => "uint64_t".into(),
    }
}

fn default_c_type_for_return(returns_value: bool, return_bits: u16) -> String {
    if !returns_value {
        return "void".into();
    }
    match return_bits {
        1 => "bool".into(),
        8 => "uint8_t".into(),
        16 => "uint16_t".into(),
        32 => "uint32_t".into(),
        _ => "uint64_t".into(),
    }
}

fn propagate_scc_summaries(
    analysis: &Analysis,
    facts_map: HashMap<u64, LocalSummaryFacts>,
) -> HashMap<u64, StoredInterprocSummary> {
    let seed: HashSet<u64> = analysis.noreturn_functions.iter().copied().collect();
    propagate_scc_summaries_with(
        &seed,
        |t| analysis.display_name(t).is_some_and(is_known_noreturn_name),
        facts_map,
    )
}

fn propagate_scc_summaries_with(
    noreturn_seed: &HashSet<u64>,
    is_noreturn_sym: impl Fn(u64) -> bool,
    facts_map: HashMap<u64, LocalSummaryFacts>,
) -> HashMap<u64, StoredInterprocSummary> {
    propagate_scc_summaries_full(noreturn_seed, is_noreturn_sym, facts_map).0
}

fn propagate_scc_summaries_full(
    noreturn_seed: &HashSet<u64>,
    is_noreturn_sym: impl Fn(u64) -> bool,
    facts_map: HashMap<u64, LocalSummaryFacts>,
) -> (
    HashMap<u64, StoredInterprocSummary>,
    HashMap<u64, ExportAritySummary>,
) {
    let mut nodes: Vec<u64> = facts_map.keys().copied().collect();
    nodes.sort_unstable();

    let mut edges: HashMap<u64, Vec<u64>> = HashMap::with_capacity(facts_map.len());
    let mut noreturn_set: HashSet<u64> = noreturn_seed.clone();

    for (&va, facts) in &facts_map {
        if facts.known_noreturn {
            noreturn_set.insert(va);
        }
        let mut callees: Vec<u64> = facts.abi_reads.forwarded.keys().copied().collect();
        callees.extend(facts.fp_abi_reads.forwarded.keys().copied());
        for b in &facts.exit_blocks {
            for s in &b.steps {
                if let BlockStep::Call {
                    target: Some(t), ..
                } = *s
                {
                    callees.push(t);
                    if is_noreturn_sym(t) {
                        noreturn_set.insert(t);
                    }
                }
            }
        }
        callees.sort_unstable();
        callees.dedup();
        edges.insert(va, callees);
    }

    let sccs = iterative_tarjan_sccs(&nodes, &edges);
    let mut results: HashMap<u64, StoredInterprocSummary> = HashMap::with_capacity(facts_map.len());
    let mut arities_out: HashMap<u64, ExportAritySummary> = HashMap::with_capacity(facts_map.len());

    for scc in &sccs {
        if scc.len() > 1 {
            // Cyclic SCC greatest-fixed-point check for mutual recursion that sinks only
            // into already-known `noreturn` targets (and never hits a real return).
            let mut candidate_nr: HashSet<u64> = noreturn_set.clone();
            for &va in scc {
                candidate_nr.insert(va);
            }
            loop {
                let mut dropped = false;
                let mut check_set = noreturn_set.clone();
                for &va in scc {
                    if candidate_nr.contains(&va) {
                        check_set.insert(va);
                    }
                }
                for &va in scc {
                    if candidate_nr.contains(&va)
                        && !eval_local_noreturn(&facts_map[&va], &check_set)
                    {
                        candidate_nr.remove(&va);
                        dropped = true;
                    }
                }
                if !dropped {
                    break;
                }
            }
            for &va in scc {
                if candidate_nr.contains(&va) {
                    noreturn_set.insert(va);
                }
            }
        }
        let max_iters = if scc.len() > 1 { 4 } else { 1 };
        for _ in 0..max_iters {
            let mut changed = false;
            for &va in scc {
                let facts = &facts_map[&va];
                let reg_count = facts.abi_reg_names.len().min(8);

                let nr = noreturn_set.contains(&va) || eval_local_noreturn(facts, &noreturn_set);
                if nr && noreturn_set.insert(va) {
                    changed = true;
                }

                // Bottom-up arity merging local reads + known callee arities.
                let mut required = facts.abi_reads.local;
                for (&callee, &entry_mask) in &facts.abi_reads.forwarded {
                    if let Some(callee_sum) = results.get(&callee)
                        && let Some(arity) = callee_sum.arity
                    {
                        let shift = usize::from(arity).min(reg_count);
                        let supplied = if shift >= 16 {
                            u16::MAX
                        } else {
                            (1u16 << shift) - 1
                        };
                        required |= supplied & entry_mask;
                    }
                }
                for fedge in &facts.forwarded_edges {
                    let c_slot = usize::from(fedge.caller_slot);
                    let e_slot = usize::from(fedge.callee_slot);
                    if let Some(callee_sum) = results.get(&fedge.callee)
                        && let Some(c_arity) = callee_sum.arity
                        && e_slot < usize::from(c_arity)
                        && c_slot < reg_count
                    {
                        required |= 1u16 << c_slot;
                    }
                }
                let has_unresolved_forward = facts
                    .abi_reads
                    .forwarded
                    .keys()
                    .any(|callee| !results.contains_key(callee));
                let inferred_arity = (u16::BITS - required.leading_zeros()) as usize;
                let arity_u8 = facts.proto_arity.or_else(|| {
                    (inferred_arity > 0 || !has_unresolved_forward)
                        .then(|| u8::try_from(inferred_arity).ok())
                        .flatten()
                });
                let arity = usize::from(arity_u8.unwrap_or(0));

                // Bottom-up param pointer-ness & widths propagation.
                let mut ptr_mask = (facts.local_ptr_mask & !facts.local_int_only_mask)
                    | facts.proto_param_ptr_mask;
                let mut widths = facts.local_param_widths.clone();
                if widths.len() < arity {
                    widths.resize(arity, u16::from(facts.arch.bits() / 8).max(4));
                }
                for (i, &pw) in facts.proto_param_widths.iter().enumerate() {
                    if i < widths.len() && pw > 0 {
                        widths[i] = pw;
                    }
                }
                for fedge in facts
                    .forwarded_edges
                    .iter()
                    .chain(&facts.ptr_forwarded_edges)
                {
                    let c_slot = usize::from(fedge.caller_slot);
                    let e_slot = usize::from(fedge.callee_slot);
                    if let Some(callee_sum) = results.get(&fedge.callee) {
                        let callee_arity = usize::from(callee_sum.arity.unwrap_or(0));
                        if e_slot < callee_arity
                            && e_slot < 64
                            && c_slot < 64
                            && (callee_sum.param_ptr_mask & (1u64 << e_slot)) != 0
                            && (facts.local_int_only_mask & (1u64 << c_slot)) == 0
                        {
                            ptr_mask |= 1u64 << c_slot;
                            if c_slot < widths.len() {
                                widths[c_slot] = (facts.arch.bits() / 8).clamp(4, 8) as u16;
                            }
                        }
                        if e_slot < callee_arity
                            && c_slot < widths.len()
                            && widths[c_slot] == 0
                            && let Some(&cw) = callee_sum.param_widths.get(e_slot)
                            && cw > 0
                        {
                            widths[c_slot] = cw;
                        }
                    }
                }

                // Bottom-up return value propagation.
                let mut returns_value = facts.local_returns_value;
                let mut return_reg = facts.local_return_reg.clone();
                let mut return_bits = facts.local_return_bits;
                let mut tail_return_type: Option<String> = None;
                if !returns_value && !nr {
                    for &tc in &facts.tail_callees {
                        if let Some(tsum) = results.get(&tc)
                            && !tsum.noreturn
                            && tsum.returns_value
                        {
                            returns_value = true;
                            if return_bits == 0 {
                                return_bits = tsum.return_bits;
                            }
                            if return_reg.is_empty() {
                                return_reg = tsum.return_reg.clone();
                            }
                            if tail_return_type.is_none() && !tsum.return_type.is_empty() {
                                tail_return_type = Some(tsum.return_type.clone());
                            }
                        }
                    }
                }
                if nr {
                    returns_value = false;
                    return_bits = 0;
                    return_reg.clear();
                } else if let Some(pr) = facts.proto_returns_value {
                    returns_value = pr;
                    if let Some(pb) = facts.proto_return_bits {
                        return_bits = pb;
                    }
                }

                let param_regs: Vec<String> = facts
                    .abi_reg_names
                    .iter()
                    .take(arity)
                    .map(|r| (*r).to_owned())
                    .collect();
                let ptr_default_w = u16::from(facts.arch.bits() / 8).max(4);
                let final_widths: Vec<u16> = (0..arity)
                    .map(|i| {
                        let w = widths.get(i).copied().unwrap_or(0);
                        if w == 0 { ptr_default_w } else { w }
                    })
                    .collect();
                let param_types: Vec<String> = if facts.proto_param_types.len() >= arity {
                    facts.proto_param_types[..arity].to_vec()
                } else {
                    (0..arity)
                        .map(|i| {
                            let is_ptr = i < 64 && (ptr_mask & (1u64 << i)) != 0;
                            default_c_type_for_param(final_widths[i], is_ptr)
                        })
                        .collect()
                };
                let return_type = facts
                    .proto_return_type
                    .clone()
                    .or(tail_return_type)
                    .unwrap_or_else(|| default_c_type_for_return(returns_value, return_bits));

                let summary = StoredInterprocSummary {
                    va,
                    arity: arity_u8,
                    variadic: facts.variadic || facts.proto_variadic,
                    noreturn: nr,
                    sret_x8: facts.sret_x8,
                    returns_value,
                    return_bits,
                    stack_args: facts.stack_args.clone(),
                    param_types,
                    return_type,
                    param_regs,
                    param_widths: final_widths,
                    param_ptr_mask: ptr_mask,
                    return_reg,
                    stack_delta: facts.stack_delta,
                    preserved_regs: facts.preserved_regs.clone(),
                };
                if results.get(&va) != Some(&summary) {
                    results.insert(va, summary);
                    changed = true;
                }
                let mut fp_required = facts.fp_abi_reads.local;
                let fp_reg_count = facts.fp_reg_count.min(8);
                for (&callee, &entry_mask) in &facts.fp_abi_reads.forwarded {
                    if let Some(callee_arity) = arities_out.get(&callee) {
                        let shift = callee_arity.fp_arity.min(fp_reg_count);
                        let supplied = if shift >= 16 {
                            u16::MAX
                        } else {
                            (1u16 << shift) - 1
                        };
                        fp_required |= supplied & entry_mask;
                    }
                }
                let fp_arity = (u16::BITS - fp_required.leading_zeros()) as usize;
                let exp_arity = ExportAritySummary {
                    gp_arity: arity,
                    fp_arity,
                    has_sret_x8: facts.sret_x8,
                    exportable: facts.exportable,
                };
                if arities_out.get(&va) != Some(&exp_arity) {
                    arities_out.insert(va, exp_arity);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }
    }

    // Bounded bidirectional fixed-point: Pass B (top-down) propagates caller-written ABI
    // register prefixes (for truncated/indirect callees), stack-arg slots, and pointer masks
    // down to callees; then Pass A re-runs bottom-up if anything changed (max 2 extra rounds).
    let mut incoming_regs: HashMap<u64, Vec<u16>> = HashMap::new();
    let mut incoming_stacks: HashMap<u64, Vec<Vec<(i64, u16)>>> = HashMap::new();
    let mut incoming_ptrs: HashMap<u64, Vec<u64>> = HashMap::new();
    for facts in facts_map.values() {
        for &(t, mask) in &facts.callsite_written_regs {
            incoming_regs.entry(t).or_default().push(mask);
        }
        for (t, slots) in &facts.callsite_stack_args {
            incoming_stacks.entry(*t).or_default().push(slots.clone());
        }
        for &(t, pmask) in &facts.callsite_ptr_mask {
            incoming_ptrs.entry(t).or_default().push(pmask);
        }
    }
    for _round in 0..2 {
        let mut td_changed = false;
        for scc in sccs.iter().rev() {
            for &va in scc {
                let Some(facts) = facts_map.get(&va) else {
                    continue;
                };
                let Some(sum) = results.get_mut(&va) else {
                    continue;
                };
                let reg_count = facts.abi_reg_names.len().min(8);
                let has_indirect = facts
                    .exit_blocks
                    .iter()
                    .flat_map(|b| &b.steps)
                    .any(|s| matches!(s, BlockStep::Call { target: None, .. }));
                if facts.proto_arity.is_none()
                    && (facts.truncated || has_indirect)
                    && let Some(masks) = incoming_regs.get(&va)
                    && !masks.is_empty()
                {
                    let common = masks.iter().copied().fold(u16::MAX, |a, b| a & b);
                    let mut prefix = 0usize;
                    while prefix < reg_count && (common & (1u16 << prefix)) != 0 {
                        prefix += 1;
                    }
                    let cur = usize::from(sum.arity.unwrap_or(0));
                    if prefix > cur {
                        sum.arity = u8::try_from(prefix).ok();
                        let ptr_w = u16::from(facts.arch.bits() / 8).max(4);
                        while sum.param_regs.len() < prefix {
                            let i = sum.param_regs.len();
                            sum.param_regs.push(facts.abi_reg_names[i].to_owned());
                            sum.param_widths.push(ptr_w);
                            let is_ptr = i < 64 && (sum.param_ptr_mask & (1u64 << i)) != 0;
                            sum.param_types
                                .push(default_c_type_for_param(ptr_w, is_ptr));
                        }
                        if let Some(exp) = arities_out.get_mut(&va) {
                            exp.gp_arity = prefix;
                        }
                        td_changed = true;
                    }
                }
                let cur_arity = usize::from(sum.arity.unwrap_or(0));
                if cur_arity >= reg_count
                    && sum.stack_args.is_empty()
                    && let Some(stacks) = incoming_stacks.get(&va)
                    && let Some(first) = stacks.first()
                    && !first.is_empty()
                    && stacks.iter().all(|s| s == first)
                {
                    sum.stack_args = first.clone();
                    td_changed = true;
                }
                if facts.proto_param_ptr_mask == 0
                    && cur_arity > 0
                    && let Some(pmasks) = incoming_ptrs.get(&va)
                    && !pmasks.is_empty()
                {
                    let common_p = pmasks.iter().copied().fold(u64::MAX, |a, b| a & b);
                    let arity_mask = if cur_arity >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << cur_arity) - 1
                    };
                    let add =
                        common_p & arity_mask & !sum.param_ptr_mask & !facts.local_int_only_mask;
                    if add != 0 {
                        sum.param_ptr_mask |= add;
                        for i in 0..cur_arity.min(64) {
                            if (add & (1u64 << i)) != 0 && i < sum.param_types.len() {
                                sum.param_types[i] = "void *".into();
                            }
                        }
                        td_changed = true;
                    }
                }
            }
        }
        if !td_changed {
            break;
        }
        // Refresh caller pointer/arity facts bottom-up once after top-down refinement.
        for scc in &sccs {
            for &va in scc {
                let Some(facts) = facts_map.get(&va) else {
                    continue;
                };
                let mut add_ptr = 0u64;
                for fedge in facts
                    .forwarded_edges
                    .iter()
                    .chain(&facts.ptr_forwarded_edges)
                {
                    let c_slot = usize::from(fedge.caller_slot);
                    let e_slot = usize::from(fedge.callee_slot);
                    if let Some(csum) = results.get(&fedge.callee)
                        && e_slot < usize::from(csum.arity.unwrap_or(0))
                        && e_slot < 64
                        && c_slot < 64
                        && (csum.param_ptr_mask & (1u64 << e_slot)) != 0
                        && (facts.local_int_only_mask & (1u64 << c_slot)) == 0
                    {
                        add_ptr |= 1u64 << c_slot;
                    }
                }
                if add_ptr != 0
                    && let Some(sum) = results.get_mut(&va)
                {
                    sum.param_ptr_mask |= add_ptr;
                    for i in 0..sum.param_types.len().min(64) {
                        if (add_ptr & (1u64 << i)) != 0
                            && facts.proto_param_types.len() < sum.param_types.len()
                        {
                            sum.param_types[i] = "void *".into();
                        }
                    }
                }
            }
        }
    }

    (results, arities_out)
}

/// Compute bottom-up Tarjan SCC interprocedural summaries across the entire binary in parallel.
pub fn compute_whole_binary_summaries(
    analysis: &Analysis,
    workers: usize,
) -> HashMap<u64, StoredInterprocSummary> {
    let mut funcs: Vec<&Function> = analysis
        .functions
        .iter()
        .filter(|f| !is_stub_section(analysis, f.start))
        .collect();
    if funcs.is_empty() {
        return HashMap::new();
    }
    funcs.sort_unstable_by(|a, b| {
        let sa = a.end.saturating_sub(a.start);
        let sb = b.end.saturating_sub(b.start);
        sb.cmp(&sa).then_with(|| a.start.cmp(&b.start))
    });
    let library = shared_default_type_library();
    let worker_count = workers.clamp(1, 16).min(funcs.len());
    let next_idx = AtomicUsize::new(0);

    let local_chunks: Vec<Vec<(u64, LocalSummaryFacts)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut out = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(&f) = funcs.get(idx) else {
                        break;
                    };
                    out.push((f.start, extract_local_facts(analysis, f, library)));
                }
                out
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let mut facts_map = HashMap::with_capacity(funcs.len());
    for chunk in local_chunks {
        for (va, facts) in chunk {
            facts_map.insert(va, facts);
        }
    }

    propagate_scc_summaries(analysis, facts_map)
}

/// Compute bottom-up Tarjan SCC interprocedural summaries AND export GP/FP arities in a single
/// whole-binary pass (used by streaming `export-c` to avoid a separate Pass-1 full SSA decode).
pub fn compute_whole_binary_summaries_with_arities(
    analysis: &Analysis,
    workers: usize,
) -> (
    HashMap<u64, StoredInterprocSummary>,
    HashMap<u64, ExportAritySummary>,
) {
    let mut seen = BTreeSet::new();
    let funcs: Vec<&Function> = analysis
        .functions
        .iter()
        .filter(|f| seen.insert(f.start) && !is_stub_section(analysis, f.start))
        .collect();
    if funcs.is_empty() {
        return (HashMap::new(), HashMap::new());
    }
    let library = shared_default_type_library();
    let worker_count = workers.clamp(1, 10).min(funcs.len());
    let next_idx = AtomicUsize::new(0);
    let active_large = AtomicUsize::new(0);

    let local_chunks: Vec<Vec<(u64, LocalSummaryFacts)>> = std::thread::scope(|scope| {
        let mut handles = Vec::with_capacity(worker_count);
        for _ in 0..worker_count {
            handles.push(scope.spawn(|| {
                let mut out = Vec::new();
                loop {
                    let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                    let Some(&f) = funcs.get(idx) else {
                        break;
                    };
                    let is_large = f.end.saturating_sub(f.start) > 16_384;
                    if is_large {
                        while active_large
                            .try_update(Ordering::Acquire, Ordering::Relaxed, |cur| {
                                (cur < 2).then_some(cur + 1)
                            })
                            .is_err()
                        {
                            std::thread::yield_now();
                        }
                    }
                    let facts = extract_local_facts_inner(
                        analysis,
                        f,
                        library,
                        None,
                        MAX_INTERPROC_LOCAL_INSNS,
                        EXPORT_RETRY_LOCAL_INSNS,
                    );
                    if is_large {
                        active_large.fetch_sub(1, Ordering::Release);
                    }
                    out.push((f.start, facts));
                }
                out
            }));
        }
        handles
            .into_iter()
            .map(|h| h.join().unwrap_or_default())
            .collect()
    });

    let mut facts_map = HashMap::with_capacity(funcs.len());
    for chunk in local_chunks {
        for (va, facts) in chunk {
            facts_map.insert(va, facts);
        }
    }

    let seed: HashSet<u64> = analysis.noreturn_functions.iter().copied().collect();
    propagate_scc_summaries_full(
        &seed,
        |t| analysis.display_name(t).is_some_and(is_known_noreturn_name),
        facts_map,
    )
}

/// Compute bounded bottom-up Tarjan SCC interprocedural summaries rooted at `root_va`
/// (used on cold stateless single-function decompilation without a `--store`).
pub fn compute_subgraph_summaries(
    analysis: &Analysis,
    root_va: u64,
    max_nodes: usize,
) -> HashMap<u64, StoredInterprocSummary> {
    let truncated_bodies = BTreeSet::new();
    compute_subgraph_summaries_with_bodies(
        analysis,
        root_va,
        None,
        &BTreeMap::new(),
        &truncated_bodies,
        max_nodes,
        MAX_INTERPROC_LOCAL_INSNS,
    )
}

/// Compute bounded bottom-up Tarjan SCC interprocedural summaries rooted at `root_va`,
/// reusing already-lifted `ZirFunction` bodies for `root_va` and pre-lifted callees.
pub fn compute_subgraph_summaries_with_bodies(
    analysis: &Analysis,
    root_va: u64,
    root_zir: Option<&ZirFunction>,
    pre_lifted: &BTreeMap<u64, ZirFunction>,
    truncated_bodies: &BTreeSet<u64>,
    max_nodes: usize,
    local_budget: usize,
) -> HashMap<u64, StoredInterprocSummary> {
    if max_nodes == 0 {
        return HashMap::new();
    }
    let local_budget = local_budget.max(1);
    let library = shared_default_type_library();
    let mut facts_map: HashMap<u64, LocalSummaryFacts> = HashMap::new();
    let mut visited = BTreeSet::new();
    let mut queue = VecDeque::from([root_va]);
    let mut steps = 0usize;

    while let Some(va) = queue.pop_front() {
        if facts_map.len() >= max_nodes || steps >= MAX_SUBGRAPH_SCAN_STEPS {
            break;
        }
        steps += 1;
        if !visited.insert(va) {
            continue;
        }
        if is_stub_section(analysis, va) {
            continue;
        }
        let pre = if va == root_va {
            root_zir.map(|z| (z, z.instruction_count() >= local_budget))
        } else {
            pre_lifted.get(&va).map(|z| {
                (
                    z,
                    truncated_bodies.contains(&va) || z.instruction_count() >= local_budget,
                )
            })
        };
        let provisional_func;
        let func = if let Some(f) = analysis.function(va).filter(|f| f.start == va) {
            f
        } else if pre.is_some() {
            provisional_func = Function {
                start: va,
                end: va.saturating_add(1),
                name: format!("sub_{va:x}"),
                source: "Provisional",
            };
            &provisional_func
        } else {
            continue;
        };
        let facts = extract_local_facts_inner(analysis, func, library, pre, local_budget, 0);
        for &callee in facts.abi_reads.forwarded.keys() {
            if !visited.contains(&callee) {
                queue.push_back(callee);
            }
        }
        for b in &facts.exit_blocks {
            for s in &b.steps {
                if let BlockStep::Call {
                    target: Some(t), ..
                } = *s
                    && !visited.contains(&t)
                {
                    let is_tiny = analysis
                        .function(t)
                        .is_some_and(|f| f.end.saturating_sub(f.start) <= 512);
                    if is_tiny {
                        queue.push_front(t);
                    } else {
                        queue.push_back(t);
                    }
                }
            }
        }
        facts_map.insert(va, facts);
    }

    propagate_scc_summaries(analysis, facts_map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeMap;
    use zeus_core::arch::Architecture;

    fn mk_facts(
        _va: u64,
        exit_blocks: Vec<ExitBlockFacts>,
        forwarded_edges: Vec<ForwardedParamUse>,
        known_noreturn: bool,
    ) -> LocalSummaryFacts {
        let mut forwarded_map = BTreeMap::new();
        for b in &exit_blocks {
            for s in &b.steps {
                if let BlockStep::Call {
                    target: Some(t), ..
                } = *s
                {
                    forwarded_map.entry(t).or_insert(0b11);
                }
            }
        }
        LocalSummaryFacts {
            arch: Architecture::X86_64,
            abi_reg_names: vec!["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
            entry_block: 0,
            exit_blocks,
            abi_reads: AbiReads {
                local: 0,
                forwarded: forwarded_map,
                ..AbiReads::default()
            },
            fp_abi_reads: AbiReads::default(),
            fp_reg_count: 0,
            exportable: true,
            forwarded_edges,
            ptr_forwarded_edges: Vec::new(),
            callsite_written_regs: Vec::new(),
            callsite_stack_args: Vec::new(),
            callsite_ptr_mask: Vec::new(),
            local_ptr_mask: 0,
            local_int_only_mask: 0,
            local_param_widths: vec![0; 6],
            sret_x8: false,
            variadic: false,
            known_noreturn,
            truncated: false,
            local_returns_value: false,
            local_return_reg: String::new(),
            local_return_bits: 0,
            tail_callees: Vec::new(),
            stack_args: Vec::new(),
            stack_delta: 0,
            preserved_regs: Vec::new(),
            proto_arity: None,
            proto_variadic: false,
            proto_returns_value: None,
            proto_return_bits: None,
            proto_return_type: None,
            proto_param_types: Vec::new(),
            proto_param_ptr_mask: 0,
            proto_param_widths: Vec::new(),
        }
    }

    #[test]
    fn tarjan_scc_propagates_transitive_noreturn_and_pointer_params_bottom_up() {
        let seed = HashSet::new();
        // Call chain: entry(0x1000) -> mid(0x2000) -> fatal(0x3000) -> abort_stub(0x4000)
        // Plus return_func(0x5000) has a real Return.
        // Plus deref_leaf(0x6000) takes arg0 as pointer; wrapper(0x7000) forwards arg1 -> deref_leaf arg0.
        let mut map = HashMap::new();

        map.insert(0x4000, mk_facts(0x4000, vec![], vec![], true));
        map.insert(
            0x3000,
            mk_facts(
                0x3000,
                vec![ExitBlockFacts {
                    steps: vec![
                        BlockStep::Call {
                            target: Some(0x4000),
                            is_tail: true,
                        },
                        BlockStep::Return,
                    ],
                    successors: vec![],
                }],
                vec![],
                false,
            ),
        );
        map.insert(
            0x2000,
            mk_facts(
                0x2000,
                vec![ExitBlockFacts {
                    steps: vec![BlockStep::Call {
                        target: Some(0x3000),
                        is_tail: false,
                    }],
                    successors: vec![],
                }],
                vec![],
                false,
            ),
        );
        map.insert(
            0x1000,
            mk_facts(
                0x1000,
                vec![
                    ExitBlockFacts {
                        steps: vec![],
                        successors: vec![1, 2],
                    },
                    ExitBlockFacts {
                        steps: vec![BlockStep::Call {
                            target: Some(0x2000),
                            is_tail: false,
                        }],
                        successors: vec![],
                    },
                    ExitBlockFacts {
                        steps: vec![BlockStep::Return],
                        successors: vec![],
                    },
                ],
                vec![],
                false,
            ),
        );

        // Mutual recursion SCC without return: f(0x8000) <-> g(0x8010) and g calls fatal(0x3000)
        map.insert(
            0x8000,
            mk_facts(
                0x8000,
                vec![ExitBlockFacts {
                    steps: vec![
                        BlockStep::Call {
                            target: Some(0x8010),
                            is_tail: true,
                        },
                        BlockStep::Return,
                    ],
                    successors: vec![],
                }],
                vec![],
                false,
            ),
        );
        map.insert(
            0x8010,
            mk_facts(
                0x8010,
                vec![
                    ExitBlockFacts {
                        steps: vec![],
                        successors: vec![1, 2],
                    },
                    ExitBlockFacts {
                        steps: vec![BlockStep::Call {
                            target: Some(0x3000),
                            is_tail: false,
                        }],
                        successors: vec![],
                    },
                    ExitBlockFacts {
                        steps: vec![
                            BlockStep::Call {
                                target: Some(0x8000),
                                is_tail: true,
                            },
                            BlockStep::Return,
                        ],
                        successors: vec![],
                    },
                ],
                vec![],
                false,
            ),
        );

        let mut deref_leaf = mk_facts(
            0x6000,
            vec![ExitBlockFacts {
                steps: vec![BlockStep::Return],
                successors: vec![],
            }],
            vec![],
            false,
        );
        deref_leaf.abi_reads.local = 0b1;
        deref_leaf.local_ptr_mask = 0b1;
        deref_leaf.local_param_widths[0] = 8;
        deref_leaf.local_returns_value = true;
        deref_leaf.local_return_reg = "eax".into();
        deref_leaf.local_return_bits = 32;
        map.insert(0x6000, deref_leaf);

        let mut wrapper = mk_facts(
            0x7000,
            vec![ExitBlockFacts {
                steps: vec![
                    BlockStep::Call {
                        target: Some(0x6000),
                        is_tail: true,
                    },
                    BlockStep::Return,
                ],
                successors: vec![],
            }],
            vec![ForwardedParamUse {
                callee: 0x6000,
                caller_slot: 1,
                callee_slot: 0,
            }],
            false,
        );
        wrapper.tail_callees = vec![0x6000];
        map.insert(0x7000, wrapper);

        let out = propagate_scc_summaries_with(&seed, |_| false, map);
        assert!(out[&0x4000].noreturn);
        assert!(out[&0x3000].noreturn);
        assert!(
            out[&0x2000].noreturn,
            "3-deep wrapper should propagate noreturn"
        );
        assert!(
            !out[&0x1000].noreturn,
            "caller with normal return branch must not be noreturn"
        );
        assert!(out[&0x8010].noreturn);
        assert!(
            out[&0x8000].noreturn,
            "cyclic SCC sinking into noreturn should propagate"
        );

        // Verify pointer-ness & arity & tail return propagation:
        assert_eq!(out[&0x7000].arity, Some(2));
        assert_eq!(
            out[&0x7000].param_ptr_mask & (1 << 1),
            1 << 1,
            "forwarded param 1 to deref_leaf param 0 should mark ptr bit 1"
        );
        assert!(out[&0x7000].returns_value);
        assert_eq!(out[&0x7000].return_bits, 32);

        // Forwarding wrapper whose callee is absent from results leaves arity as None.
        let mut missing_map = HashMap::new();
        let mut fwd_only = mk_facts(
            0,
            vec![ExitBlockFacts {
                steps: vec![
                    BlockStep::Call {
                        target: Some(0x9999),
                        is_tail: false,
                    },
                    BlockStep::Return,
                ],
                successors: vec![],
            }],
            vec![],
            false,
        );
        fwd_only.abi_reads.forwarded.insert(0x9999, 1);
        missing_map.insert(0x9000, fwd_only);
        let missing_out = propagate_scc_summaries_with(&HashSet::new(), |_| false, missing_map);
        assert_eq!(missing_out[&0x9000].arity, None);
    }

    #[test]
    fn bidirectional_top_down_propagates_regs_stack_args_and_ptr_mask() {
        let mut map = HashMap::new();
        let mut caller = mk_facts(
            0x1000,
            vec![ExitBlockFacts {
                steps: vec![
                    BlockStep::Call {
                        target: Some(0x2000),
                        is_tail: false,
                    },
                    BlockStep::Return,
                ],
                successors: vec![],
            }],
            vec![],
            false,
        );
        caller.callsite_written_regs.push((0x2000, 0b11_1111));
        caller.callsite_ptr_mask.push((0x2000, 0b00_0001));
        caller.callsite_stack_args.push((0x2000, vec![(8, 8)]));
        map.insert(0x1000, caller);

        let mut callee = mk_facts(
            0x2000,
            vec![ExitBlockFacts {
                steps: vec![BlockStep::Return],
                successors: vec![],
            }],
            vec![],
            false,
        );
        callee.abi_reads.local = 0b11;
        callee.truncated = true;
        map.insert(0x2000, callee);

        let out = propagate_scc_summaries_with(&HashSet::new(), |_| false, map);
        assert_eq!(out[&0x2000].arity, Some(6));
        assert_eq!(out[&0x2000].param_ptr_mask & 1, 1);
        assert_eq!(out[&0x2000].stack_args, vec![(8, 8)]);
    }

    #[test]
    fn frame_spill_propagates_ptr_and_overwritten_reg_is_not_ptr() {
        use std::sync::Arc;
        use zeus_core::arch::{Endian, Layout, Symbol, SymbolKind};
        use zeus_ir::{ZirBlock, ZirInsn};

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.symbols.push(Symbol {
            name: "memcpy@plt".into(),
            address: Some(0x4000),
            size: 0,
            kind: SymbolKind::Import,
        });
        let analysis = Analysis::with_layout(Arc::from(Vec::new()), layout, &mut |_| {});

        let rbp = VarNode::reg("rbp", 8);
        let rsi = VarNode::reg("rsi", 8);
        let rcx = VarNode::reg("rcx", 8);
        let rdi = VarNode::reg("rdi", 8);
        let rax = VarNode::reg("rax", 8);
        let t_sp1 = VarNode::temp(1, 8);
        let t_sp2 = VarNode::temp(2, 8);
        let neg18 = VarNode::constant(0u64.wrapping_sub(0x18), 8);

        let insn = |addr: u64, op: Op, out: Option<VarNode>, inputs: Vec<VarNode>| ZirInsn {
            address: addr,
            op,
            output: out,
            inputs,
            note: None,
        };

        // Block 0 (entry): rcx = rsi; branch to 1 (slow spill/reload) or 2 (fast merge).
        // Block 1 (slow): t1 = rbp + (-0x18); *t1 = rcx; call unknown; t2 = rbp + (-0x18); rcx = *t2; -> 2
        // Block 2 (merge): rsi = rcx; call memcpy@0x4000; ret
        let zir = ZirFunction {
            name: "sub_spill".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        insn(0x1000, Op::Copy, Some(rcx.clone()), vec![rsi.clone()]),
                        insn(
                            0x1004,
                            Op::CBranch,
                            None,
                            vec![VarNode::constant(0x1010, 8), rax.clone()],
                        ),
                    ],
                    predecessors: vec![],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    insns: vec![
                        insn(
                            0x1010,
                            Op::Add,
                            Some(t_sp1.clone()),
                            vec![rbp.clone(), neg18.clone()],
                        ),
                        insn(0x1014, Op::Store, None, vec![t_sp1, rcx.clone()]),
                        insn(0x1018, Op::Call, None, vec![VarNode::constant(0x5000, 8)]),
                        insn(0x1020, Op::Add, Some(t_sp2.clone()), vec![rbp, neg18]),
                        insn(0x1024, Op::Load, Some(rcx.clone()), vec![t_sp2]),
                        insn(0x1028, Op::Branch, None, vec![VarNode::constant(0x1030, 8)]),
                    ],
                    predecessors: vec![0],
                    successors: vec![2],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1030,
                    insns: vec![
                        insn(0x1030, Op::Copy, Some(rsi.clone()), vec![rcx]),
                        insn(0x1034, Op::Call, None, vec![VarNode::constant(0x4000, 8)]),
                        insn(0x1038, Op::Return, None, vec![]),
                    ],
                    predecessors: vec![0, 1],
                    successors: vec![],
                },
            ],
        };

        let library = TypeLibrary::default();
        let regs = &["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let mut widths = [0u16; 6];
        let mut ptr_mask = 0u64;
        let mut int_only_mask = 0u64;
        let mut forwarded = Vec::new();
        let mut ptr_forwarded = Vec::new();
        infer_param_derefs_and_forwards(
            &analysis,
            &library,
            &zir,
            Architecture::X86_64,
            regs,
            &mut widths,
            &mut ptr_mask,
            &mut int_only_mask,
            &mut forwarded,
            &mut ptr_forwarded,
        );
        assert_eq!(
            ptr_mask & (1 << 1),
            1 << 1,
            "frame-pointer spill/reload across call should preserve param 1 into memcpy"
        );

        // Overwritten entry register must NOT be falsely marked as a pointer when dereferenced.
        let zir_overwrite = ZirFunction {
            name: "sub_overwrite".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                insns: vec![
                    insn(0x2000, Op::Load, Some(rsi.clone()), vec![rdi]),
                    insn(0x2004, Op::Load, Some(rax), vec![rsi]),
                    insn(0x2008, Op::Return, None, vec![]),
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let mut widths2 = [0u16; 6];
        let mut ptr_mask2 = 0u64;
        let mut int_only_mask2 = 0u64;
        let mut forwarded2 = Vec::new();
        let mut ptr_forwarded2 = Vec::new();
        infer_param_derefs_and_forwards(
            &analysis,
            &library,
            &zir_overwrite,
            Architecture::X86_64,
            regs,
            &mut widths2,
            &mut ptr_mask2,
            &mut int_only_mask2,
            &mut forwarded2,
            &mut ptr_forwarded2,
        );
        assert_eq!(
            ptr_mask2 & 1,
            1,
            "param 0 (rdi) dereferenced directly should be marked as pointer"
        );
        assert_eq!(
            ptr_mask2 & (1 << 1),
            0,
            "overwritten rsi must NOT be falsely marked as pointer"
        );

        // A 32-bit overwrite (`esi = 0`) must clear `rsi` from tracked so a subsequent
        // call to `memcpy` does NOT falsely mark param 1 as a pointer.
        let esi = VarNode::reg("esi", 4);
        let zir_subreg_overwrite = ZirFunction {
            name: "sub_subreg_overwrite".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x3000,
                insns: vec![
                    insn(0x3000, Op::Copy, Some(esi), vec![VarNode::constant(0, 4)]),
                    insn(0x3004, Op::Call, None, vec![VarNode::constant(0x4000, 8)]),
                    insn(0x3008, Op::Return, None, vec![]),
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let mut widths3 = [0u16; 6];
        let mut ptr_mask3 = 0u64;
        let mut int_only_mask3 = 0u64;
        let mut forwarded3 = Vec::new();
        let mut ptr_forwarded3 = Vec::new();
        infer_param_derefs_and_forwards(
            &analysis,
            &library,
            &zir_subreg_overwrite,
            Architecture::X86_64,
            regs,
            &mut widths3,
            &mut ptr_mask3,
            &mut int_only_mask3,
            &mut forwarded3,
            &mut ptr_forwarded3,
        );
        assert_eq!(
            ptr_mask3 & (1 << 1),
            0,
            "32-bit esi overwrite must clear rsi from tracked before memcpy"
        );
        assert!(
            forwarded3.is_empty(),
            "untouched entry registers must not emit bogus forwarded_out edges: {forwarded3:?}"
        );
    }

    #[test]
    fn tail_call_to_non_noreturn_helper_is_not_noreturn() {
        let facts = LocalSummaryFacts {
            arch: Architecture::X86_64,
            abi_reg_names: vec!["rdi", "rsi"],
            entry_block: 0,
            exit_blocks: vec![ExitBlockFacts {
                steps: vec![BlockStep::Call {
                    target: Some(0xde510),
                    is_tail: true,
                }],
                successors: Vec::new(),
            }],
            abi_reads: AbiReads::default(),
            fp_abi_reads: AbiReads::default(),
            fp_reg_count: 0,
            exportable: true,
            forwarded_edges: Vec::new(),
            ptr_forwarded_edges: Vec::new(),
            callsite_written_regs: Vec::new(),
            callsite_stack_args: Vec::new(),
            callsite_ptr_mask: Vec::new(),
            local_ptr_mask: 0,
            local_int_only_mask: 0,
            local_param_widths: Vec::new(),
            sret_x8: false,
            variadic: false,
            known_noreturn: false,
            truncated: false,
            local_returns_value: false,
            local_return_reg: "rax".to_owned(),
            local_return_bits: 64,
            tail_callees: vec![0xde510],
            stack_args: Vec::new(),
            stack_delta: 0,
            preserved_regs: Vec::new(),
            proto_arity: None,
            proto_variadic: false,
            proto_returns_value: None,
            proto_return_bits: None,
            proto_return_type: None,
            proto_param_types: Vec::new(),
            proto_param_ptr_mask: 0,
            proto_param_widths: Vec::new(),
        };
        let nr = HashSet::new();
        assert!(
            !eval_local_noreturn(&facts, &nr),
            "tail call to non-noreturn callee must not mark caller noreturn"
        );
        let mut nr_yes = HashSet::new();
        nr_yes.insert(0xde510);
        assert!(
            eval_local_noreturn(&facts, &nr_yes),
            "tail call to noreturn callee must mark caller noreturn"
        );
    }

    #[test]
    fn compute_whole_binary_summaries_is_deterministic_across_worker_counts() {
        let mut src = String::new();
        for i in 0..16 {
            src.push_str(&format!(
                "__attribute__((noinline)) int leaf_{i}(int x) {{ return x + {i}; }}\n"
            ));
        }
        src.push_str("__attribute__((noinline)) int root(int x) { int s = 0;\n");
        for i in 0..16 {
            src.push_str(&format!("  s += leaf_{i}(x + {i});\n"));
        }
        src.push_str(
            "  return s;\n}\nint main(int argc, char **argv) { (void)argv; return root(argc); }\n",
        );

        let dir = std::env::temp_dir().join(format!("zeus_ip_det_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let c_path = dir.join("det.c");
        let bin_path = dir.join("det");
        std::fs::write(&c_path, src).expect("write c");
        let status = std::process::Command::new("gcc")
            .args(["-O2", "-s"])
            .arg(&c_path)
            .arg("-o")
            .arg(&bin_path)
            .status()
            .expect("gcc");
        assert!(status.success(), "gcc failed");
        let raw = std::fs::read(&bin_path).expect("read bin");
        let _ = std::fs::remove_dir_all(&dir);

        let analysis = Analysis::analyze(std::sync::Arc::from(raw), None, None).expect("analyze");
        let sum_one = compute_whole_binary_summaries(&analysis, 1);
        let sum_four = compute_whole_binary_summaries(&analysis, 4);
        assert!(!sum_one.is_empty(), "expected non-empty summaries");
        assert_eq!(
            sum_one, sum_four,
            "summaries must match across workers=1 and workers=4"
        );
    }
}
