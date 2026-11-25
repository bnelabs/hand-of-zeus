//! Pure-Rust ZIR Virtual Machine (`ZirEmulator`).
//!
//! Executes lifted ZIR functions across any supported ISA (x86/x86-64, ARM64, ARM/Thumb,
//! RISC-V 32/64, MIPS, AVR) on any host CPU with CoW memory overlays, deterministic
//! snapshots & rewind, API stubs, breakpoints, and automatic decrypted-string recovery.

use crate::{CpuState, TraceStep};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeus_analysis::analysis::{Analysis, EdgeKind, Graph};
use zeus_arch::decode::immediate;
use zeus_core::arch::{Architecture, Endian};
use zeus_core::memory::AddressSpace;
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks};

pub const DEFAULT_STACK_BASE: u64 = 0x7FFF_0000_0000;
pub const DEFAULT_MAX_STEPS: u64 = 100_000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum EmuStopReason {
    Returned(u64),
    StepLimitReached,
    BreakpointHit(u64),
    UnresolvedBranch(u64),
    Halted(String),
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmuSnapshot {
    pub cpu: CpuState,
    pub temps: BTreeMap<u64, u64>,
    pub ram_overlay: BTreeMap<u64, u8>,
    pub step_count: u64,
    pub block_id: usize,
    pub insn_idx: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct EmuResult {
    pub stop_reason: EmuStopReason,
    pub final_state: CpuState,
    pub return_value: u64,
    pub steps_executed: u64,
    #[serde(default)]
    pub unlifted_steps: u64,
    pub trace: Vec<TraceStep>,
    pub written_ranges: Vec<(u64, Vec<u8>)>,
    pub recovered_strings: Vec<(u64, String)>,
}

pub const DEFAULT_HEAP_BASE: u64 = 0x6000_0000_0000;

pub type CallStub = Arc<dyn Fn(&mut ZirEmulator) -> u64 + Send + Sync>;

/// Lift any recognized function inside an `Analysis` into a `ZirFunction` CFG.
pub fn lift_analysis_function(analysis: &Analysis, address: u64) -> Result<ZirFunction, String> {
    let function = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let graph = Graph::for_pseudocode(analysis, function).map_err(str::to_owned)?;
    let arch = analysis.layout.architecture;

    let mut raw_blocks = Vec::with_capacity(graph.nodes.len());
    for (idx, node) in graph.nodes.iter().enumerate() {
        let first = graph.edges.partition_point(|e| e.from < idx);
        let mut succs: Vec<usize> = Vec::new();
        let mut fallthrough = None;
        let mut taken = Vec::new();
        for edge in graph.edges[first..].iter().take_while(|e| e.from == idx) {
            if matches!(edge.kind, EdgeKind::Fallthrough) {
                fallthrough = Some(edge.to);
            } else {
                taken.push(edge.to);
            }
        }
        if let Some(ft) = fallthrough {
            succs.push(ft);
        }
        for t in taken {
            if !succs.contains(&t) {
                succs.push(t);
            }
        }
        raw_blocks.push((
            node.address,
            &analysis.instructions[node.instructions.clone()],
            succs,
        ));
    }
    Ok(lift_blocks(&function.name, arch, &raw_blocks))
}

pub struct ZirEmulator {
    pub architecture: Architecture,
    pub endian: Endian,
    pub cpu: CpuState,
    pub stack_base: u64,
    pub max_steps: u64,
    pub trace: Vec<TraceStep>,
    pub breakpoints: BTreeSet<u64>,
    pub indirect_observations: Vec<(u64, u64)>,
    temps: BTreeMap<u64, u64>,
    ram_overlay: BTreeMap<u64, u8>,
    backing: Option<AddressSpace>,
    written_addrs: BTreeSet<u64>,
    call_stubs: BTreeMap<u64, CallStub>,
    heap_cursor: u64,
    unlifted_steps: u64,
    step_count: u64,
}

impl ZirEmulator {
    pub fn new(architecture: Architecture, endian: Endian) -> Self {
        let mut cpu = CpuState::default();
        let sp_name = match architecture {
            Architecture::X86 => "esp",
            Architecture::X86_64 => "rsp",
            Architecture::Mips32 | Architecture::Mips64 => "$sp",
            _ => "sp",
        };
        cpu.registers.insert(sp_name.to_owned(), DEFAULT_STACK_BASE);
        if matches!(architecture, Architecture::X86_64) {
            cpu.registers.insert("rbp".to_owned(), DEFAULT_STACK_BASE);
        } else if matches!(architecture, Architecture::X86) {
            cpu.registers.insert("ebp".to_owned(), DEFAULT_STACK_BASE);
        }
        Self {
            architecture,
            endian,
            cpu,
            stack_base: DEFAULT_STACK_BASE,
            max_steps: DEFAULT_MAX_STEPS,
            trace: Vec::new(),
            breakpoints: BTreeSet::new(),
            indirect_observations: Vec::new(),
            temps: BTreeMap::new(),
            ram_overlay: BTreeMap::new(),
            backing: None,
            written_addrs: BTreeSet::new(),
            call_stubs: BTreeMap::new(),
            heap_cursor: DEFAULT_HEAP_BASE,
            unlifted_steps: 0,
            step_count: 0,
        }
    }

    pub fn alloc_heap(&mut self, size: u64) -> u64 {
        let addr = self.heap_cursor;
        let aligned = size.max(16).saturating_add(15) & !15;
        self.heap_cursor = self.heap_cursor.saturating_add(aligned);
        addr
    }

    pub fn unlifted_steps(&self) -> u64 {
        self.unlifted_steps
    }

    pub fn with_address_space(mut self, space: AddressSpace) -> Self {
        self.backing = Some(space);
        self
    }

    pub fn with_max_steps(mut self, max_steps: u64) -> Self {
        self.max_steps = max_steps.max(1);
        self
    }

    pub fn set_reg(&mut self, name: &str, value: u64) {
        let key = canonical_reg(self.architecture, name);
        self.cpu.registers.insert(key, value);
    }

    pub fn get_reg(&self, name: &str) -> u64 {
        let key = canonical_reg(self.architecture, name);
        self.cpu.registers.get(&key).copied().unwrap_or(0)
    }

    pub fn return_register_name(&self) -> &'static str {
        match self.architecture {
            Architecture::Arm64 => "x0",
            Architecture::Arm | Architecture::Thumb => "r0",
            Architecture::X86 => "eax",
            Architecture::X86_64 => "rax",
            Architecture::RiscV32 | Architecture::RiscV64 => "a0",
            Architecture::Mips32 | Architecture::Mips64 => "$v0",
            Architecture::Avr => "r24",
            Architecture::Other(_) => "ret",
        }
    }

    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let addr = address.wrapping_add(i as u64);
            self.ram_overlay.insert(addr, b);
            self.written_addrs.insert(addr);
        }
    }

    /// Seed initial memory without marking bytes as emulator-written outputs.
    pub fn seed_memory(&mut self, address: u64, bytes: &[u8]) {
        for (i, &b) in bytes.iter().enumerate() {
            let addr = address.wrapping_add(i as u64);
            self.ram_overlay.insert(addr, b);
        }
    }

    pub fn read_byte(&self, address: u64) -> u8 {
        if let Some(&b) = self.ram_overlay.get(&address) {
            return b;
        }
        if let Some(space) = &self.backing
            && let Some(bytes) = space.read_virtual(address, 1)
            && let Some(&b) = bytes.first()
        {
            return b;
        }
        0
    }

    pub fn read_memory(&self, address: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| self.read_byte(address.wrapping_add(i as u64)))
            .collect()
    }

    pub fn read_cstring(&self, address: u64, max_len: usize) -> String {
        let mut bytes = Vec::new();
        for i in 0..max_len {
            let b = self.read_byte(address.wrapping_add(i as u64));
            if b == 0 {
                break;
            }
            bytes.push(b);
        }
        String::from_utf8_lossy(&bytes).into_owned()
    }

    pub fn register_call_stub(&mut self, target: u64, stub: CallStub) {
        self.call_stubs.insert(target, stub);
    }

    pub fn add_breakpoint(&mut self, address: u64) {
        self.breakpoints.insert(address);
    }

    pub fn remove_breakpoint(&mut self, address: u64) {
        self.breakpoints.remove(&address);
    }

    pub fn step_count(&self) -> u64 {
        self.step_count
    }

    pub fn snapshot(&self, block_id: usize, insn_idx: usize) -> EmuSnapshot {
        EmuSnapshot {
            cpu: self.cpu.clone(),
            temps: self.temps.clone(),
            ram_overlay: self.ram_overlay.clone(),
            step_count: self.step_count,
            block_id,
            insn_idx,
        }
    }

    pub fn restore(&mut self, snap: &EmuSnapshot) {
        self.cpu = snap.cpu.clone();
        self.temps = snap.temps.clone();
        self.ram_overlay = snap.ram_overlay.clone();
        self.step_count = snap.step_count;
    }

    fn read_var(&self, node: &VarNode) -> u64 {
        let raw = match node.space {
            Space::Constant => node.offset,
            Space::Temp => self.temps.get(&node.offset).copied().unwrap_or(0),
            Space::Stack => {
                let addr = self.stack_base.wrapping_add(node.offset);
                self.read_int(addr, node.size)
            }
            Space::Register => {
                let name = node.name.as_deref().unwrap_or("");
                self.eval_expr(name)
            }
            Space::Ram => self.read_int(node.offset, node.size),
        };
        mask_size(raw, node.size)
    }

    fn write_var(&mut self, node: &VarNode, value: u64) {
        let masked = mask_size(value, node.size);
        match node.space {
            Space::Constant => {}
            Space::Temp => {
                self.temps.insert(node.offset, masked);
            }
            Space::Stack => {
                let addr = self.stack_base.wrapping_add(node.offset);
                self.write_int(addr, masked, node.size);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    if node.size == 1 {
                        // Preserve upper bytes for 8-bit register writes (e.g., `al`, `dl`)
                        let prev = self.cpu.registers.get(&key).copied().unwrap_or(0);
                        self.cpu
                            .registers
                            .insert(key, (prev & !0xFF) | (masked & 0xFF));
                    } else if node.size == 2 {
                        let prev = self.cpu.registers.get(&key).copied().unwrap_or(0);
                        self.cpu
                            .registers
                            .insert(key, (prev & !0xFFFF) | (masked & 0xFFFF));
                    } else {
                        // 32-bit and 64-bit writes zero-extend into full architectural register
                        self.cpu.registers.insert(key, masked);
                    }
                }
            }
            Space::Ram => {
                self.write_int(node.offset, masked, node.size);
            }
        }
    }

    fn resolve_address(&self, node: &VarNode) -> u64 {
        match node.space {
            Space::Constant | Space::Ram => node.offset,
            Space::Stack => self.stack_base.wrapping_add(node.offset),
            Space::Temp => self.temps.get(&node.offset).copied().unwrap_or(0),
            Space::Register => {
                let expr = node.name.as_deref().unwrap_or("");
                self.eval_expr(expr)
            }
        }
    }

    /// Evaluate simple register or memory address expressions such as:
    /// `"rdi"`, `"rdi + rcx"`, `"x0, x1"`, `"rdi + rcx*4 + 8"`, `"x0, #0x10"`.
    fn eval_expr(&self, expr: &str) -> u64 {
        let trimmed = expr.trim();
        if trimmed.is_empty() {
            return 0;
        }
        if matches!(trimmed, "xzr" | "wzr" | "zero") {
            return 0;
        }
        if let Some(val) = immediate(trimmed) {
            return val;
        }
        // Fast path: single register without operators
        if !trimmed.contains(['+', '-', '*', ',']) {
            return self.get_reg(trimmed);
        }
        // Normalize commas and +/- spacing so we can sum signed terms cleanly
        let normalized = trimmed.replace([',', '+'], " + ").replace('-', " - ");
        let tokens: Vec<&str> = normalized.split_whitespace().collect();
        let mut acc: u64 = 0;
        let mut sign: i64 = 1;
        for tok in tokens {
            match tok {
                "+" => sign = 1,
                "-" => sign = -1,
                _ => {
                    let term_val = if let Some((lhs, rhs)) = tok.split_once('*') {
                        let a = self.eval_atom(lhs.trim());
                        let b = self.eval_atom(rhs.trim());
                        a.wrapping_mul(b)
                    } else {
                        self.eval_atom(tok)
                    };
                    if sign >= 0 {
                        acc = acc.wrapping_add(term_val);
                    } else {
                        acc = acc.wrapping_sub(term_val);
                    }
                    sign = 1;
                }
            }
        }
        acc
    }

    fn eval_atom(&self, tok: &str) -> u64 {
        let cleaned = tok.trim().trim_start_matches('#');
        if cleaned.is_empty() || matches!(cleaned, "xzr" | "wzr" | "zero") {
            return 0;
        }
        if let Some(val) = immediate(cleaned) {
            return val;
        }
        self.get_reg(cleaned)
    }

    fn read_int(&self, address: u64, size: u16) -> u64 {
        let len = (size as usize).clamp(1, 8);
        let bytes = self.read_memory(address, len);
        let mut buf = [0u8; 8];
        match self.endian {
            Endian::Little => {
                buf[..len].copy_from_slice(&bytes);
                u64::from_le_bytes(buf)
            }
            Endian::Big => {
                buf[8 - len..].copy_from_slice(&bytes);
                u64::from_be_bytes(buf)
            }
        }
    }

    fn write_int(&mut self, address: u64, value: u64, size: u16) {
        let len = (size as usize).clamp(1, 8);
        let raw = match self.endian {
            Endian::Little => value.to_le_bytes()[..len].to_vec(),
            Endian::Big => value.to_be_bytes()[8 - len..].to_vec(),
        };
        self.write_memory(address, &raw);
    }

    /// Execute one ZIR instruction, returning `Ok(StepControl)`.
    pub(crate) fn exec_insn(
        &mut self,
        func: &ZirFunction,
        block_id: usize,
        insn: &ZirInsn,
        addr_to_block: &BTreeMap<u64, usize>,
    ) -> StepControl {
        self.cpu.pc = insn.address;
        self.step_count += 1;
        if self.trace.len() < 50_000 {
            self.trace.push(TraceStep {
                step: self.step_count,
                address: insn.address,
            });
        }

        let in0 = || insn.inputs.first().map(|v| self.read_var(v)).unwrap_or(0);
        let in1 = || insn.inputs.get(1).map(|v| self.read_var(v)).unwrap_or(0);
        let out_size = insn.output.as_ref().map_or(8, |o| o.size);

        match insn.op {
            Op::Nop | Op::Phi => StepControl::Next,
            Op::Unimplemented => {
                self.unlifted_steps += 1;
                StepControl::Next
            }
            Op::Copy => {
                let v = if insn.note.as_deref() == Some("addr_of")
                    && insn.inputs.first().is_some_and(|n| n.space == Space::Stack)
                {
                    self.resolve_address(&insn.inputs[0])
                } else {
                    in0()
                };
                if let Some(out) = &insn.output {
                    self.write_var(out, v);
                }
                StepControl::Next
            }
            Op::Load => {
                let addr = insn
                    .inputs
                    .first()
                    .map(|n| self.resolve_address(n))
                    .unwrap_or(0);
                let val = self.read_int(addr, out_size);
                if let Some(out) = &insn.output {
                    self.write_var(out, val);
                }
                StepControl::Next
            }
            Op::Store => {
                if insn.inputs.len() >= 2 {
                    let addr = self.resolve_address(&insn.inputs[0]);
                    let val_node = &insn.inputs[1];
                    let val = self.read_var(val_node);
                    self.write_int(addr, val, val_node.size);
                }
                StepControl::Next
            }
            Op::Add => self.write_arith(insn, in0().wrapping_add(in1())),
            Op::Sub => self.write_arith(insn, in0().wrapping_sub(in1())),
            Op::Mul => self.write_arith(insn, in0().wrapping_mul(in1())),
            Op::UDiv => {
                let d = in1();
                self.write_arith(insn, in0().checked_div(d).unwrap_or(0))
            }
            Op::URem => {
                let d = in1();
                self.write_arith(insn, in0().checked_rem(d).unwrap_or(0))
            }
            Op::SDiv => {
                let a = sign_extend(in0(), out_size);
                let b = sign_extend(in1(), out_size);
                let res = if b == 0 { 0 } else { a.wrapping_div(b) as u64 };
                self.write_arith(insn, res)
            }
            Op::SRem => {
                let a = sign_extend(in0(), out_size);
                let b = sign_extend(in1(), out_size);
                let res = if b == 0 { 0 } else { a.wrapping_rem(b) as u64 };
                self.write_arith(insn, res)
            }
            Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
                let (fa, fb) = if out_size == 4 {
                    (
                        f64::from(f32::from_bits(in0() as u32)),
                        f64::from(f32::from_bits(in1() as u32)),
                    )
                } else {
                    (f64::from_bits(in0()), f64::from_bits(in1()))
                };
                let res = match insn.op {
                    Op::FAdd => fa + fb,
                    Op::FSub => fa - fb,
                    Op::FMul => fa * fb,
                    Op::FDiv => fa / fb,
                    _ => unreachable!(),
                };
                let bits = if out_size == 4 {
                    u64::from((res as f32).to_bits())
                } else {
                    res.to_bits()
                };
                self.write_arith(insn, bits)
            }
            Op::FCmp => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                let (fa, fb) = if sz == 4 {
                    (
                        f64::from(f32::from_bits(in0() as u32)),
                        f64::from(f32::from_bits(in1() as u32)),
                    )
                } else {
                    (f64::from_bits(in0()), f64::from_bits(in1()))
                };
                let cmp = match insn.note.as_deref() {
                    Some("==") => fa == fb,
                    Some("!=") => fa != fb,
                    Some("<") => fa < fb,
                    Some("<=") => fa <= fb,
                    Some(">") => fa > fb,
                    Some(">=") => fa >= fb,
                    _ => fa == fb,
                };
                self.write_arith(insn, u64::from(cmp))
            }
            Op::IntToFloat => {
                let src_sz = insn.inputs.first().map_or(8, |v| v.size);
                let val = if insn.note.as_deref() == Some("unsigned") {
                    mask_size(in0(), src_sz) as f64
                } else {
                    sign_extend(in0(), src_sz) as f64
                };
                let bits = if out_size == 4 {
                    u64::from((val as f32).to_bits())
                } else {
                    val.to_bits()
                };
                self.write_arith(insn, bits)
            }
            Op::FloatToInt => {
                let src_sz = insn.inputs.first().map_or(8, |v| v.size);
                let fval = if src_sz == 4 {
                    f64::from(f32::from_bits(in0() as u32))
                } else {
                    f64::from_bits(in0())
                };
                let res = if insn.note.as_deref() == Some("unsigned") {
                    fval.max(0.0) as u64
                } else {
                    (fval as i64) as u64
                };
                self.write_arith(insn, res)
            }
            Op::And => self.write_arith(insn, in0() & in1()),
            Op::Or => self.write_arith(insn, in0() | in1()),
            Op::Xor => self.write_arith(insn, in0() ^ in1()),
            Op::Not => self.write_arith(insn, !in0()),
            Op::Neg => self.write_arith(insn, (in0()).wrapping_neg()),
            Op::Shl => self.write_arith(insn, in0().wrapping_shl((in1() & 63) as u32)),
            Op::LShr => self.write_arith(insn, in0().wrapping_shr((in1() & 63) as u32)),
            Op::AShr => {
                let a = sign_extend(in0(), out_size);
                self.write_arith(insn, a.wrapping_shr((in1() & 63) as u32) as u64)
            }
            Op::ZExt | Op::Trunc => self.write_arith(insn, in0()),
            Op::SExt => {
                let src_sz = insn.inputs.first().map_or(4, |v| v.size);
                self.write_arith(insn, sign_extend(in0(), src_sz) as u64)
            }
            Op::Eq => self.write_arith(insn, u64::from(in0() == in1())),
            Op::Ne => self.write_arith(insn, u64::from(in0() != in1())),
            Op::ULt => self.write_arith(insn, u64::from(in0() < in1())),
            Op::ULe => self.write_arith(insn, u64::from(in0() <= in1())),
            Op::SLt => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                self.write_arith(
                    insn,
                    u64::from(sign_extend(in0(), sz) < sign_extend(in1(), sz)),
                )
            }
            Op::SLe => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                self.write_arith(
                    insn,
                    u64::from(sign_extend(in0(), sz) <= sign_extend(in1(), sz)),
                )
            }
            Op::Select => {
                let cond = in0() != 0;
                let t = in1();
                let f = insn.inputs.get(2).map(|v| self.read_var(v)).unwrap_or(0);
                self.write_arith(insn, if cond { t } else { f })
            }
            Op::Branch => {
                let target = in0();
                if let Some(&dst) = addr_to_block.get(&target) {
                    StepControl::JumpBlock(dst)
                } else if let Some(&dst) = func.blocks[block_id].successors.first() {
                    StepControl::JumpBlock(dst)
                } else {
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                }
            }
            Op::CBranch => {
                let cond = in0() != 0;
                let target = in1();
                let taken_block = addr_to_block.get(&target).copied().or_else(|| {
                    func.blocks[block_id]
                        .successors
                        .get(1)
                        .copied()
                        .or_else(|| func.blocks[block_id].successors.first().copied())
                });
                let fallthrough_block = func.blocks[block_id]
                    .successors
                    .iter()
                    .copied()
                    .find(|&s| Some(s) != taken_block)
                    .or_else(|| {
                        let next = block_id + 1;
                        (next < func.blocks.len()).then_some(next)
                    });
                if cond {
                    if let Some(dst) = taken_block {
                        StepControl::JumpBlock(dst)
                    } else {
                        StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                    }
                } else if let Some(dst) = fallthrough_block {
                    StepControl::JumpBlock(dst)
                } else {
                    let ret = self.get_reg(self.return_register_name());
                    StepControl::Stop(EmuStopReason::Returned(ret))
                }
            }
            Op::BranchInd => {
                let target = in0();
                self.indirect_observations.push((insn.address, target));
                if let Some(&dst) = addr_to_block.get(&target) {
                    StepControl::JumpBlock(dst)
                } else {
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                }
            }
            Op::Call | Op::CallInd => {
                let target = in0();
                if matches!(insn.op, Op::CallInd) {
                    self.indirect_observations.push((insn.address, target));
                }
                let ret_val = if let Some(stub) = self.call_stubs.get(&target).cloned() {
                    stub(self)
                } else {
                    0
                };
                if let Some(out) = &insn.output {
                    self.write_var(out, ret_val);
                } else {
                    let ret_reg = self.return_register_name();
                    self.set_reg(ret_reg, ret_val);
                }
                StepControl::Next
            }
            Op::Return => {
                let ret = insn
                    .inputs
                    .first()
                    .map(|v| self.read_var(v))
                    .unwrap_or_else(|| self.get_reg(self.return_register_name()));
                StepControl::Stop(EmuStopReason::Returned(ret))
            }
        }
    }

    fn write_arith(&mut self, insn: &ZirInsn, value: u64) -> StepControl {
        if let Some(out) = &insn.output {
            self.write_var(out, value);
        }
        StepControl::Next
    }

    /// Execute `func` starting at its entry block until return, breakpoint, or step limit.
    pub fn run_function(&mut self, func: &ZirFunction) -> EmuResult {
        if func.blocks.is_empty() {
            return self.finish(EmuStopReason::Halted(
                "Function has no basic blocks.".into(),
            ));
        }
        let addr_to_block: BTreeMap<u64, usize> = func
            .blocks
            .iter()
            .map(|b| (b.start_address, b.id))
            .collect();
        let mut block_id = func.entry;
        let mut insn_idx = 0usize;

        let stop = loop {
            if self.step_count >= self.max_steps {
                break EmuStopReason::StepLimitReached;
            }
            let Some(block) = func.blocks.get(block_id) else {
                break EmuStopReason::Halted(format!("Invalid block id {block_id}"));
            };
            if insn_idx >= block.insns.len() {
                if let Some(&next) = block.successors.first() {
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                let ret = self.get_reg(self.return_register_name());
                break EmuStopReason::Returned(ret);
            }
            let insn = &block.insns[insn_idx];
            if self.step_count > 0 && self.breakpoints.contains(&insn.address) {
                self.cpu.pc = insn.address;
                break EmuStopReason::BreakpointHit(insn.address);
            }
            match self.exec_insn(func, block_id, insn, &addr_to_block) {
                StepControl::Next => insn_idx += 1,
                StepControl::JumpBlock(next) => {
                    block_id = next;
                    insn_idx = 0;
                }
                StepControl::Stop(reason) => break reason,
            }
        };
        self.finish(stop)
    }

    /// Register pure-Rust ABI-aware stubs for standard libc memory/string/allocation imports.
    pub fn register_builtin_libc_stubs(&mut self, analysis: &Analysis) {
        let arch = analysis.layout.architecture;
        let format = analysis.layout.format;
        let arg = move |emu: &ZirEmulator, idx: usize| -> u64 {
            abi_arg_reg(arch, format, idx)
                .map(|r| emu.get_reg(r))
                .unwrap_or(0)
        };

        for sym in &analysis.layout.symbols {
            let Some(addr) = sym.address else {
                continue;
            };
            if self.call_stubs.contains_key(&addr) {
                continue;
            }
            let base = sym
                .name
                .trim()
                .strip_suffix("@plt")
                .or_else(|| sym.name.trim().strip_suffix("$stub"))
                .unwrap_or(sym.name.trim());
            let base = base
                .strip_prefix("__imp_")
                .or_else(|| base.strip_prefix("imp_"))
                .unwrap_or(base);
            let canonical = base.strip_prefix('_').unwrap_or(base);

            let stub: Option<CallStub> = match canonical {
                "strlen" => Some(Arc::new(move |emu| {
                    let s_ptr = arg(emu, 0);
                    let mut len = 0u64;
                    while len < 65_536 && emu.read_byte(s_ptr.wrapping_add(len)) != 0 {
                        len += 1;
                    }
                    len
                })),
                "strnlen" => Some(Arc::new(move |emu| {
                    let s_ptr = arg(emu, 0);
                    let max_len = arg(emu, 1).min(65_536);
                    let mut len = 0u64;
                    while len < max_len && emu.read_byte(s_ptr.wrapping_add(len)) != 0 {
                        len += 1;
                    }
                    len
                })),
                "strcmp" => Some(Arc::new(move |emu| {
                    let p1 = arg(emu, 0);
                    let p2 = arg(emu, 1);
                    for i in 0..65_536u64 {
                        let a = emu.read_byte(p1.wrapping_add(i));
                        let b = emu.read_byte(p2.wrapping_add(i));
                        if a != b || a == 0 {
                            return (i64::from(a) - i64::from(b)) as u64;
                        }
                    }
                    0
                })),
                "strncmp" => Some(Arc::new(move |emu| {
                    let p1 = arg(emu, 0);
                    let p2 = arg(emu, 1);
                    let n = arg(emu, 2).min(65_536);
                    for i in 0..n {
                        let a = emu.read_byte(p1.wrapping_add(i));
                        let b = emu.read_byte(p2.wrapping_add(i));
                        if a != b || a == 0 {
                            return (i64::from(a) - i64::from(b)) as u64;
                        }
                    }
                    0
                })),
                "memcpy" | "memmove" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let src = arg(emu, 1);
                    let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
                    let buf = emu.read_memory(src, n);
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "memset" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let ch = (arg(emu, 1) & 0xFF) as u8;
                    let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
                    let buf = vec![ch; n];
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "memcmp" => Some(Arc::new(move |emu| {
                    let p1 = arg(emu, 0);
                    let p2 = arg(emu, 1);
                    let n = arg(emu, 2).min(65_536);
                    for i in 0..n {
                        let a = emu.read_byte(p1.wrapping_add(i));
                        let b = emu.read_byte(p2.wrapping_add(i));
                        if a != b {
                            return (i64::from(a) - i64::from(b)) as u64;
                        }
                    }
                    0
                })),
                "strcpy" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let src = arg(emu, 1);
                    let mut buf = Vec::new();
                    for i in 0..65_536u64 {
                        let b = emu.read_byte(src.wrapping_add(i));
                        buf.push(b);
                        if b == 0 {
                            break;
                        }
                    }
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "strncpy" => Some(Arc::new(move |emu| {
                    let dst = arg(emu, 0);
                    let src = arg(emu, 1);
                    let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
                    let mut buf = vec![0u8; n];
                    for (i, slot) in buf.iter_mut().enumerate() {
                        let b = emu.read_byte(src.wrapping_add(i as u64));
                        *slot = b;
                        if b == 0 {
                            break;
                        }
                    }
                    emu.write_memory(dst, &buf);
                    dst
                })),
                "malloc" => Some(Arc::new(move |emu| emu.alloc_heap(arg(emu, 0)))),
                "calloc" => Some(Arc::new(move |emu| {
                    let total = arg(emu, 0).saturating_mul(arg(emu, 1)).min(65_536);
                    let ptr = emu.alloc_heap(total);
                    if total > 0 {
                        emu.write_memory(ptr, &vec![0u8; total as usize]);
                    }
                    ptr
                })),
                "free" => Some(Arc::new(|_| 0)),
                _ => None,
            };
            if let Some(s) = stub {
                self.register_call_stub(addr, s);
            }
        }
    }

    /// Execute `entry_addr` inter-procedurally across `analysis` functions up to `max_call_depth`.
    pub fn run_with_analysis(
        &mut self,
        analysis: &Analysis,
        entry_addr: u64,
        max_call_depth: usize,
    ) -> Result<EmuResult, String> {
        struct CallFrame {
            func_addr: u64,
            block_id: usize,
            return_insn_idx: usize,
            output: Option<VarNode>,
            saved_temps: BTreeMap<u64, u64>,
        }

        let entry_func = lift_analysis_function(analysis, entry_addr)?;
        if entry_func.blocks.is_empty() {
            return Ok(self.finish(EmuStopReason::Halted(
                "Function has no basic blocks.".into(),
            )));
        }

        let mut funcs: BTreeMap<u64, ZirFunction> = BTreeMap::new();
        let mut addr_maps: BTreeMap<u64, BTreeMap<u64, usize>> = BTreeMap::new();
        let entry_map: BTreeMap<u64, usize> = entry_func
            .blocks
            .iter()
            .map(|b| (b.start_address, b.id))
            .collect();
        funcs.insert(entry_addr, entry_func);
        addr_maps.insert(entry_addr, entry_map);

        let mut call_stack: Vec<CallFrame> = Vec::new();
        let mut cur_func_addr = entry_addr;
        let mut block_id = funcs[&entry_addr].entry;
        let mut insn_idx = 0usize;

        let stop = loop {
            if self.step_count >= self.max_steps {
                break EmuStopReason::StepLimitReached;
            }
            let cur_func = &funcs[&cur_func_addr];
            let Some(block) = cur_func.blocks.get(block_id) else {
                break EmuStopReason::Halted(format!("Invalid block id {block_id}"));
            };
            if insn_idx >= block.insns.len() {
                if let Some(&next) = block.successors.first() {
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                let ret = self.get_reg(self.return_register_name());
                if let Some(frame) = call_stack.pop() {
                    self.temps = frame.saved_temps;
                    if let Some(out) = &frame.output {
                        self.write_var(out, ret);
                    } else {
                        let r = self.return_register_name();
                        self.set_reg(r, ret);
                    }
                    cur_func_addr = frame.func_addr;
                    block_id = frame.block_id;
                    insn_idx = frame.return_insn_idx;
                    continue;
                }
                break EmuStopReason::Returned(ret);
            }

            let insn = block.insns[insn_idx].clone();
            if self.step_count > 0 && self.breakpoints.contains(&insn.address) {
                self.cpu.pc = insn.address;
                break EmuStopReason::BreakpointHit(insn.address);
            }

            if matches!(insn.op, Op::Call | Op::CallInd) {
                self.cpu.pc = insn.address;
                self.step_count += 1;
                if self.trace.len() < 50_000 {
                    self.trace.push(TraceStep {
                        step: self.step_count,
                        address: insn.address,
                    });
                }
                let target = insn.inputs.first().map(|v| self.read_var(v)).unwrap_or(0);
                if matches!(insn.op, Op::CallInd) {
                    self.indirect_observations.push((insn.address, target));
                }
                if let Some(stub) = self.call_stubs.get(&target).cloned() {
                    let ret_val = stub(self);
                    if let Some(out) = &insn.output {
                        self.write_var(out, ret_val);
                    } else {
                        let ret_reg = self.return_register_name();
                        self.set_reg(ret_reg, ret_val);
                    }
                    insn_idx += 1;
                    continue;
                }
                let is_import_stub = analysis
                    .layout
                    .section(target)
                    .is_some_and(|s| s.name.contains("stubs") || s.name.starts_with(".plt"));
                if !is_import_stub
                    && call_stack.len() < max_call_depth
                    && analysis.function(target).is_some()
                {
                    if !funcs.contains_key(&target)
                        && let Ok(callee) = lift_analysis_function(analysis, target)
                        && !callee.blocks.is_empty()
                    {
                        let map = callee
                            .blocks
                            .iter()
                            .map(|b| (b.start_address, b.id))
                            .collect();
                        funcs.insert(target, callee);
                        addr_maps.insert(target, map);
                    }
                    if let Some(callee) = funcs.get(&target) {
                        call_stack.push(CallFrame {
                            func_addr: cur_func_addr,
                            block_id,
                            return_insn_idx: insn_idx + 1,
                            output: insn.output.clone(),
                            saved_temps: std::mem::take(&mut self.temps),
                        });
                        cur_func_addr = target;
                        block_id = callee.entry;
                        insn_idx = 0;
                        continue;
                    }
                }
                if let Some(out) = &insn.output {
                    self.write_var(out, 0);
                } else {
                    let ret_reg = self.return_register_name();
                    self.set_reg(ret_reg, 0);
                }
                insn_idx += 1;
                continue;
            }

            if insn.op == Op::Return && !call_stack.is_empty() {
                self.cpu.pc = insn.address;
                self.step_count += 1;
                if self.trace.len() < 50_000 {
                    self.trace.push(TraceStep {
                        step: self.step_count,
                        address: insn.address,
                    });
                }
                let ret = insn
                    .inputs
                    .first()
                    .map(|v| self.read_var(v))
                    .unwrap_or_else(|| self.get_reg(self.return_register_name()));
                let frame = call_stack.pop().expect("checked non-empty");
                self.temps = frame.saved_temps;
                if let Some(out) = &frame.output {
                    self.write_var(out, ret);
                } else {
                    let r = self.return_register_name();
                    self.set_reg(r, ret);
                }
                cur_func_addr = frame.func_addr;
                block_id = frame.block_id;
                insn_idx = frame.return_insn_idx;
                continue;
            }

            let cur_func = &funcs[&cur_func_addr];
            let cur_map = &addr_maps[&cur_func_addr];
            match self.exec_insn(cur_func, block_id, &insn, cur_map) {
                StepControl::Next => insn_idx += 1,
                StepControl::JumpBlock(next) => {
                    block_id = next;
                    insn_idx = 0;
                }
                StepControl::Stop(reason) => break reason,
            }
        };
        Ok(self.finish(stop))
    }

    pub fn finish(&self, stop_reason: EmuStopReason) -> EmuResult {
        let return_value = match stop_reason {
            EmuStopReason::Returned(v) => v,
            _ => self.get_reg(self.return_register_name()),
        };
        let written_ranges = self.extract_written_ranges();
        let recovered_strings = recover_strings_from_ranges(&written_ranges);
        EmuResult {
            stop_reason,
            final_state: self.cpu.clone(),
            return_value,
            steps_executed: self.step_count,
            unlifted_steps: self.unlifted_steps,
            trace: self.trace.clone(),
            written_ranges,
            recovered_strings,
        }
    }

    pub fn extract_written_ranges(&self) -> Vec<(u64, Vec<u8>)> {
        let mut ranges: Vec<(u64, Vec<u8>)> = Vec::new();
        for &addr in &self.written_addrs {
            // Skip transient stack writes unless explicitly inspected
            if addr >= self.stack_base.saturating_sub(0x10_000)
                && addr <= self.stack_base.saturating_add(0x10_000)
            {
                continue;
            }
            let byte = self.ram_overlay.get(&addr).copied().unwrap_or(0);
            if let Some((start, buf)) = ranges.last_mut()
                && start.wrapping_add(buf.len() as u64) == addr
            {
                buf.push(byte);
                continue;
            }
            ranges.push((addr, vec![byte]));
        }
        ranges
    }
}

pub(crate) enum StepControl {
    Next,
    JumpBlock(usize),
    Stop(EmuStopReason),
}

/// High-level "Emulate / Emulate-to-Decrypt" helper over an analyzed binary.
pub fn emulate_analysis_function(
    analysis: &Analysis,
    address: u64,
    initial_regs: &BTreeMap<String, u64>,
    initial_mem: &[(u64, Vec<u8>)],
    max_steps: u64,
) -> Result<EmuResult, String> {
    let space = AddressSpace::from_layout(Arc::clone(&analysis.bytes), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
        .with_address_space(space)
        .with_max_steps(max_steps);
    emu.register_builtin_libc_stubs(analysis);
    for (reg, &val) in initial_regs {
        emu.set_reg(reg, val);
    }
    for (addr, data) in initial_mem {
        emu.seed_memory(*addr, data);
    }
    emu.run_with_analysis(analysis, address, 16)
}

fn abi_arg_reg(arch: Architecture, format: &str, idx: usize) -> Option<&'static str> {
    let regs: &[&str] = match (arch, format) {
        (Architecture::X86_64, "PE") => &["rcx", "rdx", "r8", "r9"],
        (Architecture::X86_64, _) => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        (Architecture::Arm64, _) => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        (Architecture::Arm | Architecture::Thumb, _) => &["r0", "r1", "r2", "r3"],
        (Architecture::RiscV32 | Architecture::RiscV64, _) => &["a0", "a1", "a2", "a3", "a4", "a5"],
        (Architecture::Mips32 | Architecture::Mips64, _) => &["$a0", "$a1", "$a2", "$a3"],
        _ => &["eax", "ecx", "edx"],
    };
    regs.get(idx).copied()
}

fn recover_strings_from_ranges(ranges: &[(u64, Vec<u8>)]) -> Vec<(u64, String)> {
    let mut out = Vec::new();
    for (base, bytes) in ranges {
        let mut start = None;
        for (i, &b) in bytes.iter().enumerate() {
            let printable = (0x20..=0x7E).contains(&b);
            if printable && start.is_none() {
                start = Some(i);
            } else if !printable
                && let Some(s) = start.take()
                && i - s >= 4
            {
                let text = String::from_utf8_lossy(&bytes[s..i]).into_owned();
                out.push((base.wrapping_add(s as u64), text));
            }
        }
        if let Some(s) = start
            && bytes.len() - s >= 4
        {
            let text = String::from_utf8_lossy(&bytes[s..]).into_owned();
            out.push((base.wrapping_add(s as u64), text));
        }
    }
    out
}

fn mask_size(val: u64, size: u16) -> u64 {
    match size {
        0 => 0,
        1 => val & 0xFF,
        2 => val & 0xFFFF,
        3 => val & 0xFF_FFFF,
        4 => val & 0xFFFF_FFFF,
        _ => val,
    }
}

fn sign_extend(val: u64, size: u16) -> i64 {
    match size {
        1 => (val as u8) as i8 as i64,
        2 => (val as u16) as i16 as i64,
        4 => (val as u32) as i32 as i64,
        _ => val as i64,
    }
}

pub(crate) fn canonical_reg(arch: Architecture, reg: &str) -> String {
    let lower = reg.trim().to_ascii_lowercase();
    match arch {
        Architecture::X86_64 => match lower.as_str() {
            "eax" | "ax" | "al" | "ah" => "rax".to_owned(),
            "ebx" | "bx" | "bl" | "bh" => "rbx".to_owned(),
            "ecx" | "cx" | "cl" | "ch" => "rcx".to_owned(),
            "edx" | "dx" | "dl" | "dh" => "rdx".to_owned(),
            "esi" | "si" | "sil" => "rsi".to_owned(),
            "edi" | "di" | "dil" => "rdi".to_owned(),
            "ebp" | "bp" | "bpl" => "rbp".to_owned(),
            "esp" | "sp" | "spl" => "rsp".to_owned(),
            s if s.starts_with('r')
                && (s.ends_with('d') || s.ends_with('w') || s.ends_with('b'))
                && s[1..s.len() - 1].chars().all(|c| c.is_ascii_digit()) =>
            {
                s[..s.len() - 1].to_owned()
            }
            _ => lower,
        },
        Architecture::X86 => match lower.as_str() {
            "ax" | "al" | "ah" => "eax".to_owned(),
            "bx" | "bl" | "bh" => "ebx".to_owned(),
            "cx" | "cl" | "ch" => "ecx".to_owned(),
            "dx" | "dl" | "dh" => "edx".to_owned(),
            "si" => "esi".to_owned(),
            "di" => "edi".to_owned(),
            "bp" => "ebp".to_owned(),
            "sp" => "esp".to_owned(),
            _ => lower,
        },
        Architecture::Arm64 => {
            if let Some(rest) = lower.strip_prefix('w')
                && !rest.is_empty()
                && rest.chars().all(|c| c.is_ascii_digit())
            {
                return format!("x{rest}");
            }
            lower
        }
        _ => lower,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::RawOptions;

    #[test]
    fn zir_emulator_decrypts_xor_obfuscated_string_in_x86_64() {
        // Real x86-64 routine:
        //   xor ecx, ecx                ; 31 C9
        // loop:
        //   cmp rcx, rsi                ; 48 39 F1
        //   jae done                    ; 73 0D
        //   mov al, byte ptr [rdi+rcx]  ; 8A 04 0F
        //   xor al, 0x5A                ; 34 5A
        //   mov byte ptr [rdi+rcx], al  ; 88 04 0F
        //   inc rcx                     ; 48 FF C1
        //   jmp loop                    ; EB EE
        // done:
        //   mov rax, rsi                ; 48 89 F0
        //   ret                         ; C3
        let code: &[u8] = &[
            0x31, 0xC9, // xor ecx, ecx
            0x48, 0x39, 0xF1, // cmp rcx, rsi
            0x73, 0x0D, // jae +13 -> done
            0x8A, 0x04, 0x0F, // mov al, [rdi + rcx]
            0x34, 0x5A, // xor al, 0x5A
            0x88, 0x04, 0x0F, // mov [rdi + rcx], al
            0x48, 0xFF, 0xC1, // inc rcx
            0xEB, 0xEE, // jmp -18 -> loop
            0x48, 0x89, 0xF0, // mov rax, rsi
            0xC3, // ret
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x401000,
            }),
        )
        .unwrap();

        let plaintext = b"HandOfZeus!";
        let encrypted: Vec<u8> = plaintext.iter().map(|b| b ^ 0x5A).collect();
        let buf_addr = 0x500000u64;

        let mut regs = BTreeMap::new();
        regs.insert("rdi".into(), buf_addr);
        regs.insert("rsi".into(), encrypted.len() as u64);

        let res =
            emulate_analysis_function(&analysis, 0x401000, &regs, &[(buf_addr, encrypted)], 10_000)
                .unwrap();

        assert_eq!(
            res.stop_reason,
            EmuStopReason::Returned(plaintext.len() as u64)
        );
        assert_eq!(res.return_value, plaintext.len() as u64);
        assert!(
            res.recovered_strings
                .iter()
                .any(|(addr, s)| *addr == buf_addr && s == "HandOfZeus!"),
            "expected recovered string 'HandOfZeus!', got {:?}",
            res.recovered_strings
        );
    }

    #[test]
    fn zir_emulator_supports_snapshots_rewind_and_call_stubs() {
        // ARM64: mov w0, #7; add w0, w0, #5; ret
        let code: &[u8] = &[
            0xE0, 0x00, 0x80, 0x52, // mov w0, #7
            0x00, 0x14, 0x00, 0x11, // add w0, w0, #5
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
            }),
        )
        .unwrap();
        let func = lift_analysis_function(&analysis, 0x1000).unwrap();
        let mut emu = ZirEmulator::new(Architecture::Arm64, Endian::Little);
        let snap = emu.snapshot(0, 0);
        let res = emu.run_function(&func);
        assert_eq!(res.return_value, 12);

        // Rewind to pre-execution snapshot and verify register restored to 0
        emu.restore(&snap);
        assert_eq!(emu.get_reg("x0"), 0);
        assert_eq!(emu.step_count(), 0);
    }

    #[test]
    fn interprocedural_emulation_calls_internal_callees_and_stubs() {
        // Real binary (`signal-survey`): `_summarize_readings` calls `_normalize_sample`.
        let analysis = Analysis::analyze(
            Arc::from(include_bytes!("../../../demo/signal-survey").as_slice()),
            None,
            None,
        )
        .unwrap();
        let entry = analysis.by_name("_main").unwrap();
        let res =
            emulate_analysis_function(&analysis, entry, &BTreeMap::new(), &[], 20_000).unwrap();
        assert_eq!(res.stop_reason, EmuStopReason::Returned(0));
        assert!(res.steps_executed >= 20, "steps={}", res.steps_executed);

        // Verify direct inter-procedural call in raw ARM64:
        // 0x1000: mov w0, #9; bl 0x1010; add w0, w0, #1; ret
        // 0x1010: add w0, w0, w0; ret
        let raw_code: Vec<u8> = [
            0x20, 0x01, 0x80, 0x52, // mov w0, #9
            0x03, 0x00, 0x00, 0x94, // bl +12 -> 0x1010
            0x00, 0x04, 0x00, 0x11, // add w0, w0, #1
            0xC0, 0x03, 0x5F, 0xD6, // ret
            0x00, 0x00, 0x00, 0x0B, // add w0, w0, w0
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ]
        .to_vec();
        let raw_an = Analysis::analyze(
            raw_code.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x1000,
            }),
        )
        .unwrap();
        let res = emulate_analysis_function(&raw_an, 0x1000, &BTreeMap::new(), &[], 500).unwrap();
        assert_eq!(res.stop_reason, EmuStopReason::Returned(19));
    }
}
