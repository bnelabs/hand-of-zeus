//! Trial the physical result banks in each recovered direct caller.

use crate::hir::ReturnEvidence;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::analysis::{Analysis, Function, ReferenceKind};
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks};
use zeus_types::{CallingConvention, return_register};

const MAX_CALL_SITES: usize = 12;
const MAX_CALLER_INSTRUCTIONS: usize = 4000;
const MAX_TRIAL_STEPS: usize = 4096;
const RESULT_BANKS: usize = 10;

type LiveBytes = [u16; RESULT_BANKS];
type StackReads = BTreeSet<(u64, u16)>;

#[derive(Default)]
struct CallerTrials {
    integer_uses: Vec<u64>,
    discarded: Vec<u64>,
    floating_uses: Vec<u64>,
    floating_width: Option<u16>,
    register_uses: Vec<(u64, u16)>,
    stack_uses: Vec<(u64, StackReads)>,
}

#[derive(Default)]
struct SiteTrial {
    reads: u16,
    float_widths: u8,
    integer_uncertain: bool,
}

/// Refine an unresolved machine result using caller observations. The boolean
/// records a floating-point result so the integer range is suppressed.
pub(crate) fn refine(
    analysis: &Analysis,
    target: &Function,
    code: &mut ZirFunction,
    convention: CallingConvention,
    register: &str,
) -> Option<(ReturnEvidence, bool)> {
    if register != return_register(convention) {
        return None;
    }
    let target_reads_al = code.blocks.iter().flat_map(|b| &b.insns).any(|i| {
        i.inputs.iter().any(|v| {
            v.space == Space::Register
                && v.version == 0
                && matches!(v.name.as_deref(), Some("rax" | "eax" | "ax" | "al"))
        })
    });
    let callers = observe(
        analysis,
        target,
        convention,
        banks(convention),
        None,
        target_reads_al,
    );
    if !callers.integer_uses.is_empty() {
        return Some((
            ReturnEvidence::CallerUse {
                register: register.into(),
                call_sites: callers.integer_uses,
            },
            false,
        ));
    }
    if callers.floating_width.is_none() && callers.discarded.is_empty() {
        return None;
    }
    let (evidence, floating) =
        if let (Some(width), Some(&name)) = (callers.floating_width, banks(convention).get(1)) {
            if !preserves_entry_results(code, convention) {
                return None;
            }
            (
                ReturnEvidence::CallerUse {
                    register: name.into(),
                    call_sites: callers.floating_uses,
                },
                Some(VarNode::reg(name, width)),
            )
        } else {
            if !preserves_entry_results(code, convention)
                && !(matches!(
                    convention,
                    CallingConvention::SysVAmd64 | CallingConvention::Win64
                ) && target.name.starts_with("sub_"))
            {
                return None;
            }
            (
                ReturnEvidence::CallerDiscard {
                    register: register.into(),
                    call_sites: callers.discarded,
                },
                None,
            )
        };
    for insn in code.blocks.iter_mut().flat_map(|block| &mut block.insns) {
        if insn.op == Op::Return {
            insn.inputs.clear();
            insn.inputs.extend(floating.clone());
        }
    }
    Some((evidence, floating.is_some()))
}

fn banks(convention: CallingConvention) -> &'static [&'static str] {
    match convention {
        CallingConvention::Aapcs64
        | CallingConvention::SwiftArm64
        | CallingConvention::ObjcStubArm64
        | CallingConvention::GoAbiArm64 => &["x0", "v0", "x1", "v1", "v2", "v3"],
        CallingConvention::SysVAmd64
        | CallingConvention::SwiftX64
        | CallingConvention::ObjcStubX64 => &["rax", "xmm0", "rdx", "xmm1", "st0", "st1"],
        CallingConvention::Win64 => &["rax", "xmm0"],
        CallingConvention::GoAbiX64 => &["rax", "rbx", "rcx", "xmm0", "xmm1"],
        CallingConvention::Vectorcall => &["rax", "xmm0", "xmm1", "xmm2", "xmm3"],
        CallingConvention::Aapcs32 => &["r0"],
        CallingConvention::RiscVLp64 => &["a0"],
        CallingConvention::MipsO32 | CallingConvention::MipsN64 => &["v0", "v1", "f0", "f2"],
        CallingConvention::Cdecl
        | CallingConvention::Stdcall
        | CallingConvention::Fastcall
        | CallingConvention::Thiscall => &["eax", "st0", "edx"],
        CallingConvention::PowerPcSysV => &["r3", "r4", "f1"],
        CallingConvention::SuperHAbi => &["r0", "fr0"],
        CallingConvention::SparcAbi => &["o0", "i0", "f0"],
        CallingConvention::S390xAbi => &["r2", "f0"],
        CallingConvention::XtensaAbi => &["a2", "a3"],
        CallingConvention::TriCoreAbi => &["d2", "d3", "a2"],
        CallingConvention::Rh850Abi => &["r10", "r11"],
        CallingConvention::Hcs12Abi => &["d", "x", "a", "b"],
        CallingConvention::C166Keil => &["r4", "r5"],
        CallingConvention::RxAbi => &["r1", "r2"],
        CallingConvention::HexagonAbi => &["r0", "r1"],
        CallingConvention::EbpfAbi => &["r0"],
        CallingConvention::CellSpuAbi => &["r3", "r4"],
        CallingConvention::TiC28xAbi => &["acc", "r0h", "p"],
        CallingConvention::GtmMcsAbi => &["r0", "r1"],
        CallingConvention::Rl78Abi => &["ax", "bc"],
        CallingConvention::WasmAbi => &["r0"],
        CallingConvention::Unknown => &[],
    }
}

/// Certifies only that the body supplies no distinguishing result definition.
/// A legal input value can still pass through a result register unchanged.
fn preserves_entry_results(code: &ZirFunction, convention: CallingConvention) -> bool {
    let result_banks = banks(convention);
    if result_banks.len() < 2 {
        return false;
    }
    let reachable = reachable_blocks(code);
    code.blocks
        .iter()
        .filter(|block| reachable[block.id])
        .all(|block| {
            (if block.successors.is_empty() {
                block.insns.last().is_some_and(|insn| insn.op == Op::Return)
            } else {
                block
                    .insns
                    .last()
                    .is_none_or(|insn| insn.op != Op::CBranch || block.successors.len() == 2)
            }) && block.insns.iter().all(|insn| {
                !matches!(
                    insn.op,
                    Op::Call | Op::CallInd | Op::BranchInd | Op::Unimplemented
                ) && insn
                    .output
                    .as_ref()
                    .is_none_or(|out| bank_of(out, result_banks).is_none())
                    && (!matches!(
                        convention,
                        CallingConvention::Aapcs64
                            | CallingConvention::SwiftArm64
                            | CallingConvention::ObjcStubArm64
                    ) || !insn.inputs.iter().any(|input| {
                        input.space == Space::Register
                            && input.version == 0
                            && input.name.as_deref() == Some("x8")
                    }))
            })
        })
}

pub(crate) fn thumb_result_uses(analysis: &Analysis, target: &Function) -> Vec<(u64, u8, u8)> {
    observe(
        analysis,
        target,
        CallingConvention::Aapcs32,
        &["r0", "s0", "s1", "s2", "s3", "s4", "s5", "s6", "s7", "r1"],
        None,
        true,
    )
    .register_uses
    .into_iter()
    .map(|(site, mask)| {
        (
            site,
            ((mask & 1) | ((mask >> 8) & 2)) as u8,
            (mask >> 1) as u8,
        )
    })
    .collect()
}

pub(crate) fn stack_result_uses(
    analysis: &Analysis,
    target: &Function,
    convention: CallingConvention,
    pointer: &str,
    fields: &[(u64, u16)],
) -> Vec<u64> {
    let registers = match convention {
        CallingConvention::Aapcs32 => &["r0"][..],
        CallingConvention::TriCoreAbi => &["d2", "d3", "a2"][..],
        _ => return Vec::new(),
    };
    let observations = observe(analysis, target, convention, registers, Some(pointer), true);
    if observations
        .register_uses
        .iter()
        .any(|&(_, used)| used != 0)
    {
        return Vec::new();
    }
    observations
        .stack_uses
        .into_iter()
        .filter_map(|(site, reads)| {
            (fields
                .iter()
                .filter(|field| reads.contains(field))
                .take(2)
                .count()
                == 2)
                .then_some(site)
        })
        .collect()
}

pub(crate) fn result_register_uses(
    analysis: &Analysis,
    target: &Function,
    convention: CallingConvention,
    registers: &[&str],
) -> Vec<(u64, u16)> {
    observe(analysis, target, convention, registers, None, true).register_uses
}

fn find_direct_call_sites(analysis: &Analysis, target: u64, limit: usize) -> Vec<u64> {
    use zeus_core::arch::Architecture;
    let mut sites = Vec::new();
    let arch = analysis.layout.architecture;
    for sec in &analysis.layout.sections {
        if !sec.executable {
            continue;
        }
        let bytes = analysis.bytes_at(sec.address, sec.backed_size());
        match arch {
            Architecture::X86_64 | Architecture::X86 => {
                if bytes.len() < 5 {
                    continue;
                }
                for off in 0..=bytes.len() - 5 {
                    if bytes[off] == 0xE8 {
                        let rel = i32::from_le_bytes([
                            bytes[off + 1],
                            bytes[off + 2],
                            bytes[off + 3],
                            bytes[off + 4],
                        ]);
                        let va = sec.address.wrapping_add(off as u64);
                        if va.wrapping_add(5).wrapping_add(rel as i64 as u64) == target
                            && analysis.function(va).is_some_and(|f| f.start != target)
                        {
                            sites.push(va);
                            if sites.len() >= limit {
                                return sites;
                            }
                        }
                    }
                }
            }
            _ => return sites,
        }
    }
    sites
}

fn observe(
    analysis: &Analysis,
    target: &Function,
    convention: CallingConvention,
    result_banks: &[&str],
    stack_result: Option<&str>,
    target_reads_al: bool,
) -> CallerTrials {
    let Ok(incoming) = analysis.query_references(true, target.start..=target.start) else {
        return CallerTrials::default();
    };
    if result_banks.is_empty() {
        return CallerTrials::default();
    }
    let mut call_sites: Vec<u64> = incoming
        .iter()
        .filter(|r| r.kind == ReferenceKind::Call)
        .map(|r| r.from)
        .collect();
    if call_sites.is_empty() && analysis.is_fast_lazy() {
        call_sites = find_direct_call_sites(analysis, target.start, MAX_CALL_SITES + 1);
    }
    let mut callers = BTreeMap::new();
    let mut trials = CallerTrials::default();
    let mut floating_widths = 0;
    let mut other_reads = false;
    let mut opaque = false;
    for (index, call_from) in call_sites.into_iter().enumerate() {
        if index == MAX_CALL_SITES {
            opaque = true;
            break;
        }
        let site = (|| {
            let caller = analysis.function(call_from)?;
            if caller.start == target.start {
                return None;
            }
            let lifted = callers.entry(caller.start).or_insert_with(|| {
                let body = analysis
                    .function_body(caller, MAX_CALLER_INSTRUCTIONS)
                    .ok()?;
                let native = body.graph.native_blocks(&body.instructions);
                let code = lift_blocks(&caller.name, analysis.layout.architecture, &native);
                let reachable = reachable_blocks(&code);
                Some((code, reachable))
            });
            let (code, reachable) = lifted.as_ref()?;
            let (block, call) = code
                .blocks
                .iter()
                .filter(|block| reachable[block.id])
                .find_map(|block| {
                    block
                        .insns
                        .iter()
                        .position(|insn| {
                            insn.address == call_from
                                && insn.op == Op::Call
                                && insn.inputs.first().is_some_and(|dest| {
                                    dest.space == Space::Constant && dest.offset == target.start
                                })
                        })
                        .map(|index| (block.id, index))
                })?;
            let stack = if let Some(pointer) = stack_result {
                let stack = if convention == CallingConvention::TriCoreAbi {
                    "a10"
                } else {
                    "sp"
                };
                stack_reads_after_call(code, block, call, pointer, stack)
            } else {
                StackReads::new()
            };
            Some((
                scan_site(
                    code,
                    block,
                    call,
                    result_banks,
                    convention,
                    target.start,
                    target_reads_al,
                ),
                stack,
            ))
        })();
        let Some((site, stack)) = site else {
            opaque = true;
            continue;
        };
        if !stack.is_empty() {
            trials.stack_uses.push((call_from, stack));
        }
        trials.register_uses.push((call_from, site.reads));
        if site.reads & 1 != 0 {
            trials.integer_uses.push(call_from);
        } else if site.integer_uncertain {
            opaque = true;
        } else {
            trials.discarded.push(call_from);
        }
        if site.reads & 2 != 0 {
            trials.floating_uses.push(call_from);
            floating_widths |= site.float_widths;
        }
        other_reads |= site.reads & !3 != 0;
    }
    if opaque || other_reads || !trials.floating_uses.is_empty() || !trials.integer_uses.is_empty()
    {
        trials.discarded.clear();
    }
    if !opaque && !other_reads && trials.integer_uses.is_empty() {
        trials.floating_width = match floating_widths {
            1 => Some(4),
            2 => Some(8),
            _ => None,
        };
    }
    if other_reads || !trials.floating_uses.is_empty() {
        // A read of two banks can also mean a split aggregate. A single
        // scalar does not describe that output.
        trials.integer_uses.clear();
    }
    trials
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum StackAddress {
    Entry(i64),
    Current(i64),
}

impl StackAddress {
    fn difference(self, base: Self) -> Option<i64> {
        match (self, base) {
            (Self::Entry(addr), Self::Entry(base)) | (Self::Current(addr), Self::Current(base)) => {
                addr.checked_sub(base)
            }
            _ => None,
        }
    }
}

fn stack_address(
    insn: &ZirInsn,
    stack: &str,
    pointers: &BTreeMap<(Space, u64), StackAddress>,
) -> Option<StackAddress> {
    match (insn.op, insn.inputs.as_slice()) {
        (Op::Copy, [slot])
            if slot.space == Space::Stack && insn.note.as_deref() == Some("addr_of") =>
        {
            Some(StackAddress::Entry(slot.offset as i64))
        }
        (Op::Copy, [source]) => address_from(source, stack, pointers),
        (Op::Add | Op::Sub, [sp, delta]) if delta.space == Space::Constant => {
            let delta = if delta.size == 4 {
                i64::from(delta.offset as i32)
            } else {
                delta.offset as i64
            };
            let displacement = if insn.op == Op::Sub {
                delta.checked_neg()?
            } else {
                delta
            };
            match address_from(sp, stack, pointers)? {
                StackAddress::Entry(offset) => {
                    Some(StackAddress::Entry(offset.checked_add(displacement)?))
                }
                StackAddress::Current(offset) => {
                    Some(StackAddress::Current(offset.checked_add(displacement)?))
                }
            }
        }
        _ => None,
    }
}

fn address_from(
    node: &VarNode,
    stack: &str,
    pointers: &BTreeMap<(Space, u64), StackAddress>,
) -> Option<StackAddress> {
    match node.space {
        Space::Stack => Some(StackAddress::Entry(node.offset as i64)),
        Space::Register if node.name.as_deref() == Some(stack) => Some(StackAddress::Current(0)),
        _ => pointers.get(&node.base_key()).copied(),
    }
}

fn stack_reads_after_call(
    code: &ZirFunction,
    block: usize,
    call: usize,
    result: &str,
    stack: &str,
) -> StackReads {
    let mut reads = StackReads::new();
    let prior = &code.blocks[block].insns[..call];
    let start = call
        - prior
            .iter()
            .rev()
            .take(32)
            .take_while(|insn| {
                !matches!(
                    insn.op,
                    Op::Call | Op::CallInd | Op::Unimplemented | Op::Opaque
                ) && !insn
                    .output
                    .as_ref()
                    .is_some_and(|out| out.name.as_deref() == Some(stack))
            })
            .count();
    let mut pointers = BTreeMap::new();
    for instruction in &prior[start..] {
        if let Some(output) = &instruction.output {
            let address = stack_address(instruction, stack, &pointers);
            pointers.remove(&output.base_key());
            if let Some(address) = address {
                pointers.insert(output.base_key(), address);
            }
        }
    }
    let Some(&base) = pointers.get(&VarNode::reg(result, 4).base_key()) else {
        return reads;
    };
    let mut pending = VecDeque::from([(block, call + 1)]);
    let mut seen = BTreeSet::from([block]);
    let mut steps = 128_u16;
    'paths: while let Some((id, start)) = pending.pop_front() {
        let body = &code.blocks[id];
        let mut pointers = BTreeMap::new();
        for insn in &body.insns[start..] {
            let Some(left) = steps.checked_sub(1) else {
                return reads;
            };
            steps = left;
            if matches!(
                insn.op,
                Op::Call
                    | Op::CallInd
                    | Op::CallOther
                    | Op::Unimplemented
                    | Op::Opaque
                    | Op::Store
                    | Op::Atomic(_)
            ) || insn
                .output
                .as_ref()
                .is_some_and(|out| out.name.as_deref() == Some(stack))
            {
                continue 'paths;
            }
            if insn.op == Op::Load
                && let Some(ptr) = insn.inputs.first()
                && let Some(addr) = address_from(ptr, stack, &pointers)
                && let Some(delta) = addr.difference(base)
                && (0..1024).contains(&delta)
                && let Some(out) = &insn.output
            {
                reads.insert((delta as u64, out.size));
            }
            if let Some(output) = &insn.output {
                let address = stack_address(insn, stack, &pointers);
                pointers.remove(&output.base_key());
                if let Some(address) = address {
                    pointers.insert(output.base_key(), address);
                }
            }
        }
        pending.extend(
            body.successors
                .iter()
                .filter(|&&id| seen.insert(id))
                .map(|&id| (id, 0)),
        );
    }
    reads
}

fn reachable_blocks(code: &ZirFunction) -> Vec<bool> {
    let mut reachable = vec![false; code.blocks.len()];
    let mut work = vec![code.entry];
    while let Some(id) = work.pop() {
        if let Some(seen) = reachable.get_mut(id)
            && !std::mem::replace(seen, true)
        {
            work.extend(&code.blocks[id].successors);
        }
    }
    reachable
}

fn scan_site(
    code: &ZirFunction,
    block: usize,
    call: usize,
    banks: &[&str],
    convention: CallingConvention,
    target_addr: u64,
    target_reads_al: bool,
) -> SiteTrial {
    let mut live = [0; RESULT_BANKS];
    for (bytes, name) in live.iter_mut().zip(banks) {
        *bytes = low_bytes(if floating(name) { 16 } else { 8 });
    }
    let mut trial = SiteTrial::default();
    let mut work = VecDeque::from([(block, call + 1, live)]);
    let mut visited = vec![[0; RESULT_BANKS]; code.blocks.len()];
    let mut steps = MAX_TRIAL_STEPS;
    while let Some((block, start, mut live)) = work.pop_front() {
        let block = &code.blocks[block];
        for (index, insn) in block.insns.iter().enumerate().skip(start) {
            if live.iter().all(|&bytes| bytes == 0) {
                break;
            }
            let Some(remaining) = steps.checked_sub(1) else {
                // A bounded prefix can provide positive observations only.
                trial.integer_uncertain = true;
                return trial;
            };
            steps = remaining;
            if matches!(insn.op, Op::Return | Op::Unimplemented) {
                // A RET created by the lifter may represent forwarding. A
                // machine effect that is absent from the IR cannot close a trial.
                trial.integer_uncertain |= live[0] != 0;
                live.fill(0);
                break;
            }
            if !discarding_idiom(insn) {
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    for input in insn.inputs.iter().take(1) {
                        record_read(
                            &mut trial,
                            banks,
                            live,
                            insn.op,
                            input,
                            low_bytes(input.size),
                        );
                    }
                } else {
                    for (operand, input) in insn.inputs.iter().enumerate() {
                        // The old storage operand of an inserted subregister
                        // models preserved lanes. The processor does not inspect it.
                        if insn.op == Op::InsertBits && operand == 0 {
                            continue;
                        }
                        let examined = read_bytes(insn, index, &block.insns, operand, input);
                        record_read(&mut trial, banks, live, insn.op, input, examined);
                    }
                }
            }
            if matches!(insn.op, Op::Call | Op::CallInd) {
                // x0 can become the next call's first argument. SysV AL can be
                // its hidden vector-argument count, even when the ISA has one operand.
                trial.integer_uncertain |= match convention {
                    CallingConvention::Aapcs32
                    | CallingConvention::Aapcs64
                    | CallingConvention::SwiftArm64
                    | CallingConvention::ObjcStubArm64 => live[0] != 0,
                    CallingConvention::SysVAmd64
                    | CallingConvention::SwiftX64
                    | CallingConvention::ObjcStubX64 => {
                        let calls_same_non_al = insn.op == Op::Call
                            && !target_reads_al
                            && insn.inputs.first().is_some_and(|d| {
                                d.space == Space::Constant && d.offset == target_addr
                            });
                        !calls_same_non_al && (live[0] & 1 != 0)
                    }
                    _ => false,
                };
                live.fill(0);
                break;
            }
            if let Some(out) = &insn.output
                && let Some(bank) = bank_of(out, banks)
            {
                let written = if self_copy(insn) {
                    if !floating(banks[bank]) && out.size == 4 {
                        !low_bytes(4)
                    } else {
                        0
                    }
                } else if insn.op == Op::InsertBits {
                    let [_, value, offset] = insn.inputs.as_slice() else {
                        trial.integer_uncertain |= live[0] != 0;
                        break;
                    };
                    low_bytes(value.size)
                        .checked_shl((offset.offset / 8) as u32)
                        .unwrap_or(0)
                } else if !floating(banks[bank]) && out.size == 4 {
                    low_bytes(8)
                } else {
                    low_bytes(out.size)
                };
                live[bank] &= !written;
            }
        }
        if live[0] != 0
            && (block.successors.is_empty()
                || block.insns.last().is_some_and(|insn| {
                    insn.op == Op::BranchInd
                        || (insn.op == Op::CBranch && block.successors.len() != 2)
                }))
        {
            trial.integer_uncertain = true;
        }
        for &next in &block.successors {
            let added = &mut visited[next];
            if live
                .iter()
                .zip(*added)
                .any(|(&live, prior)| live & !prior != 0)
            {
                for (seen, live) in added.iter_mut().zip(live) {
                    *seen |= live;
                }
                work.push_back((next, 0, *added));
            }
        }
    }
    trial
}

fn bank_of(input: &VarNode, banks: &[&str]) -> Option<usize> {
    let name = input
        .name
        .as_deref()
        .filter(|_| input.space == Space::Register)?;
    banks.iter().position(|&bank| bank == name)
}

fn floating(name: &str) -> bool {
    name.starts_with('v')
        || name.starts_with("xmm")
        || name.starts_with("st")
        || matches!(name, "s0" | "s1" | "s2" | "s3" | "s4" | "s5" | "s6" | "s7")
}

fn low_bytes(size: u16) -> u16 {
    u16::MAX
        .checked_shr(u32::from(16u16.saturating_sub(size)))
        .unwrap_or(0)
}

fn self_copy(insn: &ZirInsn) -> bool {
    insn.op == Op::Copy && insn.output.as_ref() == insn.inputs.first()
}

fn discarding_idiom(insn: &ZirInsn) -> bool {
    use zeus_ir::{arm64, simd::VectorOp, x86};
    self_copy(insn)
        || (insn.inputs.len() == 2
            && insn.inputs[0] == insn.inputs[1]
            && matches!(
                insn.op,
                Op::Xor
                    | Op::Sub
                    | Op::Vector(VectorOp::Xor | VectorOp::Subtract(_))
                    | Op::X86Flags(x86::FlagOperation::Subtract | x86::FlagOperation::Xor)
                    | Op::Arm64Flags(arm64::FlagOperation::Subtract)
            ))
}

fn read_bytes(
    insn: &ZirInsn,
    index: usize,
    code: &[ZirInsn],
    operand: usize,
    input: &VarNode,
) -> u16 {
    if insn.op == Op::LShr
        && operand == 0
        && let Some(next) = code.get(index + 1)
        && next.address == insn.address
        && next.op == Op::Trunc
        && insn.output.as_ref() == next.inputs.first()
        && let (Some(view), Some(shift)) = (&next.output, insn.inputs.get(1))
        && shift.space == Space::Constant
        && shift.offset < 128
        && shift.offset.is_multiple_of(8)
    {
        return low_bytes(view.size) << (shift.offset / 8);
    }
    low_bytes(input.size)
}

fn record_read(
    trial: &mut SiteTrial,
    banks: &[&str],
    live: LiveBytes,
    op: Op,
    input: &VarNode,
    bytes: u16,
) {
    let Some(bank) = bank_of(input, banks) else {
        return;
    };
    if live[bank] & bytes == 0 {
        return;
    }
    trial.reads |= 1 << bank;
    if bank == 1 && super::native_abi::fp_consumer(op) && live[bank] & bytes == bytes {
        trial.float_widths |= match input.size {
            4 => 1,
            8 => 2,
            _ => 0,
        };
    }
}
