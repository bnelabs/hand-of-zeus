//! Entry-relative stack and frame pointer facts on the native control-flow graph.

use crate::ir::{Op, Space, ZirFunction};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_arch::structured::{OpKind, ShiftExtend, StructuredInsn};
use zeus_arch::x86::operand_width;
use zeus_core::arch::Architecture;

pub type NativeBlock<'a> = (u64, &'a [Instruction], Vec<usize>);

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Frame {
    sp: Option<i64>,
    fp: Option<i64>,
}

impl Frame {
    pub fn at_blocks(arch: Architecture, blocks: &[NativeBlock<'_>]) -> Vec<Self> {
        Self::with_transfers(arch, blocks, &[])
    }

    pub(crate) fn with_transfers(
        arch: Architecture,
        blocks: &[NativeBlock<'_>],
        transfers: &[(u64, u64)],
    ) -> Vec<Self> {
        let empty_deltas = BTreeMap::new();
        let empty_noreturn = BTreeSet::new();
        Self::with_call_deltas(arch, blocks, transfers, &empty_deltas, &empty_noreturn)
    }

    pub fn with_call_deltas(
        arch: Architecture,
        blocks: &[NativeBlock<'_>],
        transfers: &[(u64, u64)],
        call_deltas: &BTreeMap<u64, i64>,
        noreturn_targets: &BTreeSet<u64>,
    ) -> Vec<Self> {
        if blocks.is_empty() {
            return Vec::new();
        }
        let mut incoming = vec![None; blocks.len()];
        incoming[0] = Some(Self {
            sp: Some(0),
            fp: None,
        });
        let mut queue = VecDeque::from([0]);
        let mut exceptional = BTreeMap::<u64, Vec<usize>>::new();
        for &(at, target) in transfers {
            if let Ok(block) = blocks.binary_search_by_key(&target, |(address, _, _)| *address) {
                exceptional.entry(at).or_default().push(block);
            }
        }
        let is_padding = |r: &Instruction| {
            let m = r.mnemonic.trim().to_ascii_lowercase();
            matches!(m.as_str(), "nop" | "nopw" | "nopl" | "endbr32" | "endbr64")
                || (m == "xchg" && r.operands.replace(' ', "") == "ax,ax")
        };
        while let Some(index) = queue.pop_front() {
            let mut state = incoming[index].expect("queued block has a frame");
            let (_, rows, successors) = &blocks[index];
            let mut propagate = |successor: usize, outgoing: Self| {
                let Some(input) = incoming.get_mut(successor) else {
                    return;
                };
                let merged = input.map_or(outgoing, |old: Self| Self {
                    sp: old.sp.filter(|_| old.sp == outgoing.sp),
                    fp: old.fp.filter(|_| old.fp == outgoing.fp),
                });
                if *input != Some(merged) {
                    *input = Some(merged);
                    queue.push_back(successor);
                }
            };
            let mut ri = 0usize;
            let mut ended_noreturn = false;
            let mut pre_sub = 0i64;
            while ri < rows.len() {
                let row = &rows[ri];
                if let Some(handlers) = exceptional.get(&row.address) {
                    for &handler in handlers {
                        propagate(handler, state);
                    }
                }
                if arch == Architecture::X86
                    && row.flow == Flow::Call
                    && row.target == Some(row.address.wrapping_add(u64::from(row.size)))
                    && let Some(next_row) = rows.get(ri + 1)
                    && next_row.mnemonic == "pop"
                    && matches!(
                        next_row.operands.trim(),
                        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp"
                    )
                {
                    state.invalidate(arch, next_row.operands.trim());
                    ri += 2;
                    continue;
                }
                if arch == Architecture::X86
                    && row.flow == Flow::Call
                    && row.target.is_some_and(|t| noreturn_targets.contains(&t))
                    && rows[ri + 1..].iter().all(is_padding)
                {
                    ended_noreturn = true;
                    break;
                }
                if arch == Architecture::X86 {
                    if row.flow == Flow::Call && row.target.is_none() {
                        let ind_pop = infer_x86_indirect_call_sret_pop(rows, ri, pre_sub);
                        if ind_pop > 0 {
                            state.sp = state.sp.and_then(|off| off.checked_add(ind_pop));
                        }
                        pre_sub = 0;
                    } else if row.flow == Flow::Call {
                        pre_sub = 0;
                    } else if let Some(d) = x86_sp_delta_insn(row) {
                        if d < 0 {
                            pre_sub = pre_sub.saturating_add(-d);
                        } else {
                            pre_sub = 0;
                        }
                    } else if !matches!(row.mnemonic.as_str(), "nop" | "endbr32" | "lea" | "mov") {
                        // Keep pre_sub intact across arg-setup moves/loads.
                    }
                }
                state = state.after_with_call_deltas(arch, row, call_deltas);
                ri += 1;
            }
            if !ended_noreturn {
                for &successor in successors {
                    propagate(successor, state);
                }
            }
        }
        incoming
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()
    }

    pub fn after_with_call_deltas(
        mut self,
        arch: Architecture,
        row: &Instruction,
        call_deltas: &BTreeMap<u64, i64>,
    ) -> Self {
        if arch == Architecture::X86
            && row.flow == Flow::Call
            && let Some(target) = row.target
            && let Some(&delta) = call_deltas.get(&target)
            && delta != 0
        {
            self.sp = self.sp.and_then(|off| off.checked_add(delta));
            return self;
        }
        self.after(arch, row)
    }

    fn after_structured(
        mut self,
        arch: Architecture,
        row: &Instruction,
        s: &StructuredInsn,
    ) -> Self {
        let op = s.opcode.as_str();
        if matches!(
            op,
            ".byte" | "syscall" | "sysenter" | "int" | "svc" | "hvc" | "smc" | "ecall"
        ) {
            return Self::default();
        }
        if row.flow != Flow::Linear {
            return self;
        }
        let (sp, fp) = registers(arch);
        let intel = matches!(arch, Architecture::X86 | Architecture::X86_64);
        let is_sp = |name: &str| name == sp;
        let is_fp = |name: &str| fp == Some(name) || (arch == Architecture::Arm64 && name == "fp");

        if intel {
            let word = if arch == Architecture::X86_64 { 8 } else { 4 };
            match op {
                "push" => {
                    let count = match s.operands.first() {
                        Some(OpKind::Reg(r)) if r.bits == 16 => 2,
                        Some(OpKind::Mem(m)) if m.bits == 16 => 2,
                        _ => word,
                    };
                    self.sp = self.sp.and_then(|off| off.checked_sub(count));
                    return self;
                }
                "pop" => {
                    let count = match s.operands.first() {
                        Some(OpKind::Reg(r)) if r.bits == 16 => 2,
                        Some(OpKind::Mem(m)) if m.bits == 16 => 2,
                        _ => word,
                    };
                    self.sp = self.sp.and_then(|off| off.checked_add(count));
                    if let Some(OpKind::Reg(r)) = s.operands.first() {
                        self.invalidate(arch, &r.name);
                    }
                    return self;
                }
                "leave" => {
                    self.sp = self.fp.and_then(|off| off.checked_add(word));
                    self.fp = None;
                    return self;
                }
                "enter" => {
                    if let [
                        OpKind::Imm { value: alloc, .. },
                        OpKind::Imm { value: 0, .. },
                    ] = s.operands.as_slice()
                    {
                        let new_fp = self.sp.and_then(|off| off.checked_sub(word));
                        self.fp = new_fp;
                        self.sp = new_fp.and_then(|off| off.checked_sub(*alloc));
                    } else {
                        return Self::default();
                    }
                    return self;
                }
                "pusha" | "pushad" | "popa" | "popad" | "pushf" | "pushfd" | "pushfq" | "popf"
                | "popfd" | "popfq" => {
                    return Self::default();
                }
                "xchg" | "xadd" => {
                    for operand in &s.operands {
                        if let OpKind::Reg(r) = operand {
                            self.invalidate(arch, &r.name);
                        }
                    }
                    return self;
                }
                "cmp" | "test" | "bt" | "nop" | "endbr64" | "endbr32" => return self,
                _ => {}
            }
        }

        if matches!(arch, Architecture::Arm | Architecture::Thumb) {
            match op {
                "push" => {
                    if let Some(OpKind::RegList(regs)) = s.operands.first() {
                        let bytes = i64::try_from(regs.len()).unwrap_or(0) * 4;
                        self.sp = self.sp.and_then(|off| off.checked_sub(bytes));
                        return self;
                    }
                }
                "pop" => {
                    if let Some(OpKind::RegList(regs)) = s.operands.first() {
                        if regs.iter().any(|r| r.name == "sp") {
                            self.sp = None;
                        } else {
                            let bytes = i64::try_from(regs.len()).unwrap_or(0) * 4;
                            self.sp = self.sp.and_then(|off| off.checked_add(bytes));
                        }
                        return self;
                    }
                }
                "vpush" => {
                    if let Some(OpKind::RegList(regs)) = s.operands.first() {
                        let bytes: i64 = regs.iter().map(|r| i64::from(r.bytes())).sum();
                        self.sp = self.sp.and_then(|off| off.checked_sub(bytes));
                        return self;
                    }
                }
                "vpop" => {
                    if let Some(OpKind::RegList(regs)) = s.operands.first() {
                        let bytes: i64 = regs.iter().map(|r| i64::from(r.bytes())).sum();
                        self.sp = self.sp.and_then(|off| off.checked_add(bytes));
                        return self;
                    }
                }
                _ if (op.starts_with("ldm")
                    || op.starts_with("stm")
                    || op.starts_with("vldm")
                    || op.starts_with("vstm")) =>
                {
                    if s.prefixes.writeback
                        && let [OpKind::Reg(base), OpKind::RegList(regs)] = s.operands.as_slice()
                        && base.name == "sp"
                    {
                        let bytes: i64 = regs.iter().map(|r| i64::from(r.bytes())).sum();
                        let delta = if op.ends_with("db") || op.ends_with("da") {
                            -bytes
                        } else {
                            bytes
                        };
                        self.sp = self.sp.and_then(|off| off.checked_add(delta));
                    }
                    return self;
                }
                _ => {}
            }
        }

        if !intel {
            for operand in &s.operands {
                if let OpKind::Mem(mem) = operand
                    && let (Some(base), Some(delta)) = (&mem.base, mem.writeback_disp)
                {
                    let val = self
                        .value(arch, &base.name)
                        .and_then(|v| v.checked_add(delta));
                    self.set(arch, &base.name, val);
                }
            }
            if matches!(
                op,
                "stxr" | "stlxr" | "stxrb" | "stlxrb" | "stxrh" | "stlxrh" | "stxp" | "stlxp"
            ) && let Some(OpKind::Reg(dst)) = s.operands.first()
            {
                self.invalidate(arch, &dst.name);
            }
            if op.starts_with("st") || matches!(op, "cmp" | "cmn" | "tst" | "teq") {
                return self;
            }
            if (op.starts_with("ldp") || op.starts_with("ldnp"))
                && let Some(OpKind::Reg(dst2)) = s.operands.get(1)
            {
                self.invalidate(arch, &dst2.name);
            }
        }

        let Some(OpKind::Reg(dst)) = s.operands.first() else {
            return self;
        };
        if !is_sp(&dst.name) && !is_fp(&dst.name) {
            self.invalidate(arch, &dst.name);
            return self;
        }
        if matches!(op, "addvl" | "addpl") && is_sp(&dst.name) {
            self.sp = None;
            return self;
        }
        let value = match op {
            "mov" => match s.operands.get(1) {
                Some(OpKind::Reg(src)) => self.value(arch, &src.name),
                _ => None,
            },
            "lea" if intel => match s.operands.get(1) {
                Some(OpKind::Mem(mem)) if mem.index.is_none() => mem
                    .base
                    .as_ref()
                    .and_then(|b| self.relative_offset(arch, &b.name, mem.disp)),
                _ => None,
            },
            "add" | "sub" | "adds" | "subs" => {
                let (src_reg, imm_op, shift_op) = if s.operands.len() >= 3
                    && let Some(OpKind::Reg(r)) = s.operands.get(1)
                {
                    (r, s.operands.get(2), s.operands.get(3))
                } else {
                    (dst, s.operands.get(1), None)
                };
                match imm_op {
                    Some(OpKind::Imm { value: imm, .. }) => {
                        let shift = match shift_op {
                            None => Some(1i64),
                            Some(OpKind::Shift(ShiftExtend::Lsl(0))) => Some(1i64),
                            Some(OpKind::Shift(ShiftExtend::Lsl(12)))
                                if arch == Architecture::Arm64 =>
                            {
                                Some(1i64 << 12)
                            }
                            _ => None,
                        };
                        shift.and_then(|mult| {
                            let scaled = imm.checked_mul(mult)?;
                            let origin = self.value(arch, &src_reg.name)?;
                            if op.starts_with("sub") {
                                origin.checked_sub(scaled)
                            } else {
                                origin.checked_add(scaled)
                            }
                        })
                    }
                    _ => None,
                }
            }
            _ => None,
        };
        self.set(arch, &dst.name, value);
        self
    }

    fn value(self, arch: Architecture, register: &str) -> Option<i64> {
        let (sp, fp) = registers(arch);
        match register {
            reg if reg == sp => self.sp,
            "fp" if arch == Architecture::Arm64 => self.fp,
            reg if fp == Some(reg) => self.fp,
            _ => None,
        }
    }

    pub fn sp_offset(self) -> Option<i64> {
        self.sp
    }

    pub fn relative_offset(self, arch: Architecture, register: &str, offset: i64) -> Option<i64> {
        self.value(arch, register)?.checked_add(offset)
    }

    pub fn after(mut self, arch: Architecture, row: &Instruction) -> Self {
        if let Some(s) = row.structured.as_ref() {
            return self.after_structured(arch, row, s);
        }
        let op = row.mnemonic.trim_end_matches(".w");
        if matches!(
            op,
            ".byte" | "syscall" | "sysenter" | "int" | "svc" | "hvc" | "smc" | "ecall"
        ) {
            return Self::default();
        }
        if row.flow != Flow::Linear {
            return self;
        }
        let args = split_operands(&row.operands);
        let arg = |index: usize| args.get(index).copied().unwrap_or("");
        let (sp, fp) = registers(arch);
        let dest = arg(0);
        let source = arg(1);
        let dest = if arch == Architecture::Arm64 && dest == "fp" {
            "x29"
        } else {
            dest
        };
        let intel = matches!(arch, Architecture::X86 | Architecture::X86_64);
        let riscv = matches!(arch, Architecture::RiscV32 | Architecture::RiscV64);
        if intel {
            let word = if arch == Architecture::X86_64 { 8 } else { 4 };
            match op {
                "push" | "pop" => {
                    let count = if operand_width(dest) == Some(16) {
                        2
                    } else {
                        word
                    };
                    let delta = if op == "push" { -count } else { count };
                    self.sp = self.sp.and_then(|offset| offset.checked_add(delta));
                    if op == "pop" {
                        self.invalidate(arch, dest);
                    }
                    return self;
                }
                "leave" => {
                    self.sp = self.fp.and_then(|offset| offset.checked_add(word));
                    self.fp = None;
                    return self;
                }
                "enter" | "pusha" | "pushad" | "popa" | "popad" | "pushf" | "pushfq" | "popf"
                | "popfq" => {
                    return Self::default();
                }
                "xchg" | "xadd" => {
                    self.invalidate(arch, dest);
                    self.invalidate(arch, source);
                    return self;
                }
                _ => {}
            }
        }
        if matches!(arch, Architecture::Arm | Architecture::Thumb)
            && (matches!(op, "push" | "pop" | "vpush" | "vpop")
                || (matches!(dest, "sp!" | "r13!")
                    && (op.starts_with("ldm") || op.starts_with("stm"))))
        {
            self.sp = None;
            return self;
        }
        if !intel && !riscv {
            let mut operands = args.iter().copied().peekable();
            while let Some(part) = operands.next() {
                let address = part.trim_end_matches('!');
                let Some(inner) = address
                    .strip_prefix('[')
                    .and_then(|address| address.strip_suffix(']'))
                else {
                    continue;
                };
                let components = split_operands(inner);
                let Some(&base) = components.first() else {
                    continue;
                };
                let delta = if part.ends_with('!') {
                    Some(
                        components
                            .get(1)
                            .and_then(|offset| signed_immediate(offset)),
                    )
                } else {
                    operands.peek().map(|offset| signed_immediate(offset))
                };
                if let Some(delta) = delta {
                    let value = delta.and_then(|delta| self.value(arch, base)?.checked_add(delta));
                    self.set(arch, base, value);
                }
            }
            if matches!(
                op,
                "stxr" | "stlxr" | "stxrb" | "stlxrb" | "stxrh" | "stlxrh" | "stxp" | "stlxp"
            ) {
                self.invalidate(arch, dest);
            }
            if op.starts_with("st") || matches!(op, "cmp" | "cmn" | "tst" | "teq") {
                return self;
            }
            if op.starts_with("ldp") || op.starts_with("ldnp") {
                self.invalidate(arch, source);
            }
        } else if matches!(op, "cmp" | "test" | "bt" | "nop") {
            return self;
        }
        if dest != sp && fp != Some(dest) {
            self.invalidate(arch, dest);
            return self;
        }
        if matches!(op, "addvl" | "addpl") && dest == sp {
            self.sp = None;
            return self;
        }
        let value = match op {
            "mov" | "mv" | "c.mv" => self.value(arch, source),
            "lea" if intel => source
                .find('[')
                .and_then(|start| intel_base(&source[start..]))
                .and_then(|(reg, offset)| self.relative_offset(arch, reg, offset)),
            "add" | "sub" | "adds" | "subs" | "addi" | "addiu" | "daddiu" | "c.addi"
            | "c.addi16sp" | "c.addi4spn" => {
                let (reg, imm) = if args.len() == 2 {
                    (dest, source)
                } else {
                    (source, arg(2))
                };
                signed_immediate(imm).and_then(|imm| {
                    let origin = self.value(arch, reg)?;
                    let imm = match args.get(3) {
                        None => imm,
                        Some(shift) if arch == Architecture::Arm64 && args.len() == 4 => {
                            let shift = signed_immediate(shift.strip_prefix("lsl ")?)?;
                            match shift {
                                0 => imm,
                                12 => imm.checked_mul(1 << 12)?,
                                _ => return None,
                            }
                        }
                        _ => return None,
                    };
                    if op.starts_with("sub") {
                        origin.checked_sub(imm)
                    } else {
                        origin.checked_add(imm)
                    }
                })
            }
            "save" if matches!(arch, Architecture::Mips32 | Architecture::Mips64) => args
                .last()
                .and_then(|s| signed_immediate(s))
                .and_then(|fs| self.sp?.checked_sub(fs)),
            "restore" if matches!(arch, Architecture::Mips32 | Architecture::Mips64) => args
                .last()
                .and_then(|s| signed_immediate(s))
                .and_then(|fs| self.sp?.checked_add(fs)),
            _ => None,
        };
        self.set(arch, dest, value);
        self
    }

    fn set(&mut self, arch: Architecture, register: &str, value: Option<i64>) {
        let (sp, fp) = registers(arch);
        if register == sp {
            self.sp = value;
        } else if fp == Some(register) || (arch == Architecture::Arm64 && register == "fp") {
            self.fp = value;
        }
    }

    fn invalidate(&mut self, arch: Architecture, register: &str) {
        self.set(arch, register, None);
        match arch {
            Architecture::X86 | Architecture::X86_64 => match register {
                "esp" | "sp" | "spl" => self.sp = None,
                "ebp" | "bp" | "bpl" => self.fp = None,
                _ => {}
            },
            Architecture::Arm64 => match register {
                "wsp" => self.sp = None,
                "w29" => self.fp = None,
                _ => {}
            },
            _ => {}
        }
    }
}

pub(crate) fn x86_sp_delta_insn(row: &Instruction) -> Option<i64> {
    if row.flow != Flow::Linear {
        return None;
    }
    if let Some(s) = row.structured.as_ref() {
        return match s.opcode.as_str() {
            "push" => {
                let count = match s.operands.first() {
                    Some(OpKind::Reg(r)) if r.bits == 16 => 2,
                    Some(OpKind::Mem(m)) if m.bits == 16 => 2,
                    _ => 4,
                };
                Some(-count)
            }
            "pop" => {
                let count = match s.operands.first() {
                    Some(OpKind::Reg(r)) if r.bits == 16 => 2,
                    Some(OpKind::Mem(m)) if m.bits == 16 => 2,
                    _ => 4,
                };
                Some(count)
            }
            "sub" | "add" => {
                let [OpKind::Reg(dst), OpKind::Imm { value, .. }] = s.operands.as_slice() else {
                    return None;
                };
                if dst.name != "esp" {
                    return None;
                }
                Some(if s.opcode == "sub" { -*value } else { *value })
            }
            _ => None,
        };
    }
    let op = row.mnemonic.as_str();
    let args = split_operands(&row.operands);
    match op {
        "push" => Some(
            -if operand_width(args.first().copied().unwrap_or("")) == Some(16) {
                2
            } else {
                4
            },
        ),
        "pop" => Some(
            if operand_width(args.first().copied().unwrap_or("")) == Some(16) {
                2
            } else {
                4
            },
        ),
        "sub" | "add" if args.len() == 2 && args[0] == "esp" => {
            let imm = signed_immediate(args[1])?;
            Some(if op == "sub" { -imm } else { imm })
        }
        _ => None,
    }
}

/// Detect i386 indirect `sret` (`ret $0x4`) calls where `pre_sub == post_add_esp + 4`.
pub(crate) fn infer_x86_indirect_call_sret_pop(
    rows: &[Instruction],
    call_idx: usize,
    pre_sub: i64,
) -> i64 {
    if pre_sub < 8 {
        return 0;
    }
    for after in rows.get(call_idx + 1..).unwrap_or(&[]).iter().take(6) {
        if matches!(
            after.flow,
            Flow::Call | Flow::Jump | Flow::Conditional | Flow::Return
        ) {
            break;
        }
        if let Some(d) = x86_sp_delta_insn(after) {
            if (4..=128).contains(&d) && d % 4 == 0 && pre_sub == d + 4 {
                return 4;
            }
            break;
        }
    }
    0
}

pub(crate) fn registers(arch: Architecture) -> (&'static str, Option<&'static str>) {
    match arch {
        Architecture::Arm64 => ("sp", Some("x29")),
        Architecture::Arm | Architecture::Thumb => ("sp", None),
        Architecture::X86 => ("esp", Some("ebp")),
        Architecture::X86_64 => ("rsp", Some("rbp")),
        Architecture::RiscV32 | Architecture::RiscV64 => ("sp", Some("s0")),
        Architecture::Mips32 | Architecture::Mips64 => ("$sp", Some("$fp")),
        Architecture::M68k => ("a7", Some("a6")),
        Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::PowerPcVle => {
            ("r1", Some("r31"))
        }
        Architecture::CellSpu => ("r1", None),
        Architecture::SuperH => ("r15", Some("r14")),
        Architecture::Xtensa => ("a1", Some("a15")),
        Architecture::TriCore => ("a10", None),
        Architecture::Rh850 => ("r3", Some("r29")),
        Architecture::Hcs12 | Architecture::TiC28x | Architecture::Rl78 | Architecture::GtmMcs => {
            ("sp", None)
        }
        Architecture::C166 | Architecture::Rx => ("r0", None),
        Architecture::Sparc32 | Architecture::Sparc64 => ("o6", Some("i6")),
        Architecture::S390x => ("r15", Some("r11")),
        Architecture::Hexagon => ("r29", Some("r30")),
        Architecture::Ebpf => ("r10", None),
        Architecture::Wasm => ("sp", None),
        Architecture::Z80 | Architecture::Sm83 => ("sp", Some("ix")),
        Architecture::Mos6502 | Architecture::Wdc65816 | Architecture::Mcs51 => ("s", None),
        Architecture::Avr | Architecture::Other(_) => ("", None),
    }
}

pub fn intel_base(address: &str) -> Option<(&str, i64)> {
    let start = address.strip_prefix('[')?;
    let inner = start.strip_suffix(']')?.trim();
    if inner.contains('*') {
        return None;
    }
    if let Some(index) = inner.find(['+', '-'])
        && index > 0
    {
        let base = inner[..index].trim();
        let offset = signed_immediate(&inner[index..])?;
        Some((base, offset))
    } else {
        Some((inner, 0))
    }
}

fn default_stack_slot_name(signed_off: i64) -> String {
    if signed_off < 0 {
        format!("local_{:x}", signed_off.unsigned_abs())
    } else {
        format!("arg_stack_{:x}", signed_off as u64)
    }
}

/// Split reused non-escaping `Space::Stack` slots into distinct live-range webs so
/// independent local variables sharing one stack offset receive separate names & types.
pub fn split_stack_slot_webs(zir: &mut ZirFunction) -> usize {
    let n_blocks = zir.blocks.len();
    if n_blocks == 0 {
        return 0;
    }

    let mut escaping = BTreeSet::<i64>::new();
    let mut slot_ops = BTreeMap::<i64, Vec<(usize, usize, bool)>>::new();

    for (bid, block) in zir.blocks.iter().enumerate() {
        for (idx, insn) in block.insns.iter().enumerate() {
            match insn.op {
                Op::Load => {
                    if let Some(ptr) = insn.inputs.first()
                        && ptr.space == Space::Stack
                    {
                        slot_ops
                            .entry(ptr.offset as i64)
                            .or_default()
                            .push((bid, idx, false));
                    }
                    for inp in insn.inputs.iter().skip(1) {
                        if inp.space == Space::Stack {
                            escaping.insert(inp.offset as i64);
                        }
                    }
                }
                Op::Store => {
                    if let Some(ptr) = insn.inputs.first()
                        && ptr.space == Space::Stack
                    {
                        slot_ops
                            .entry(ptr.offset as i64)
                            .or_default()
                            .push((bid, idx, true));
                    }
                    for inp in insn.inputs.iter().skip(1) {
                        if inp.space == Space::Stack {
                            escaping.insert(inp.offset as i64);
                        }
                    }
                }
                _ => {
                    for node in insn.inputs.iter().chain(insn.output.iter()) {
                        if node.space == Space::Stack {
                            escaping.insert(node.offset as i64);
                        }
                    }
                }
            }
        }
    }

    // Slots inside an escaping stack aggregate (e.g. `&local_30` aliasing `-0x28..-0x08`)
    // share the same object lifetime and must not be split into disjoint webs.
    let mut escaping_expanded = escaping.clone();
    for &base in &escaping {
        if base < 0 {
            for &off in slot_ops.keys() {
                if off > base && off.saturating_sub(base) < 512 {
                    escaping_expanded.insert(off);
                }
            }
        }
    }

    let mut split_count = 0usize;
    let mut renames: Vec<(usize, usize, String)> = Vec::new();

    for (off, ops) in slot_ops {
        if escaping_expanded.contains(&off) {
            continue;
        }
        // Do not split store-only slots (no loads to observe disjoint webs).
        if !ops.iter().any(|&(_, _, is_store)| !is_store) {
            continue;
        }
        let store_sites: Vec<(usize, usize)> = ops
            .iter()
            .filter(|&&(_, _, is_store)| is_store)
            .map(|&(b, i, _)| (b, i))
            .collect();
        if store_sites.len() < 2 {
            continue;
        }
        let mut store_id_map = BTreeMap::new();
        for (sid, &loc) in store_sites.iter().enumerate() {
            store_id_map.insert(loc, sid);
        }

        // Per-block gen/kill for this stack offset
        let mut block_gen: Vec<Option<usize>> = vec![None; n_blocks];
        let mut block_ops: Vec<Vec<(usize, bool)>> = vec![Vec::new(); n_blocks];
        for &(bid, idx, is_store) in &ops {
            block_ops[bid].push((idx, is_store));
            if is_store {
                block_gen[bid] = store_id_map.get(&(bid, idx)).copied();
            }
        }

        // Forward may-reach dataflow using dense flat bitsets of reaching store IDs
        // (`entry_bit` = entry/uninit).
        let entry_bit = store_sites.len();
        let words = (entry_bit + 1).div_ceil(64);
        let mut reach_in = vec![0u64; n_blocks * words];
        let mut reach_out = vec![0u64; n_blocks * words];
        if zir.entry < n_blocks {
            reach_in[zir.entry * words + entry_bit / 64] |= 1u64 << (entry_bit % 64);
        }
        let mut new_in = vec![0u64; words];
        let mut new_out = vec![0u64; words];
        for _ in 0..32 {
            let mut changed = false;
            for (bid, (&gen_val, block)) in block_gen
                .iter()
                .zip(zir.blocks.iter())
                .enumerate()
                .take(n_blocks)
            {
                new_in.fill(0);
                if bid == zir.entry {
                    new_in[entry_bit / 64] |= 1u64 << (entry_bit % 64);
                }
                for &pred in &block.predecessors {
                    if pred < n_blocks {
                        let p_off = pred * words;
                        for w in 0..words {
                            new_in[w] |= reach_out[p_off + w];
                        }
                    }
                }
                if let Some(last_store) = gen_val {
                    new_out.fill(0);
                    new_out[last_store / 64] |= 1u64 << (last_store % 64);
                } else {
                    new_out.copy_from_slice(&new_in);
                }
                let b_off = bid * words;
                if new_in.as_slice() != &reach_in[b_off..b_off + words]
                    || new_out.as_slice() != &reach_out[b_off..b_off + words]
                {
                    reach_in[b_off..b_off + words].copy_from_slice(&new_in);
                    reach_out[b_off..b_off + words].copy_from_slice(&new_out);
                    changed = true;
                }
            }
            if !changed {
                break;
            }
        }

        // Union-Find over `0..ops.len()`
        let mut parent: Vec<usize> = (0..ops.len()).collect();
        fn find(p: &mut [usize], mut x: usize) -> usize {
            while p[x] != x {
                p[x] = p[p[x]];
                x = p[x];
            }
            x
        }
        fn unite(p: &mut [usize], a: usize, b: usize) {
            let ra = find(p, a);
            let rb = find(p, b);
            if ra != rb {
                p[rb] = ra;
            }
        }

        let op_index: BTreeMap<(usize, usize), usize> = ops
            .iter()
            .enumerate()
            .map(|(op_idx, &(b, i, _))| ((b, i), op_idx))
            .collect();
        let mut entry_load_anchor: Option<usize> = None;
        let mut cur = vec![0u64; words];

        for (bid, b_ops) in block_ops.iter().enumerate() {
            if b_ops.is_empty() {
                continue;
            }
            let b_off = bid * words;
            cur.copy_from_slice(&reach_in[b_off..b_off + words]);
            for &(idx, is_store) in b_ops {
                let cur_op = op_index[&(bid, idx)];
                if is_store {
                    let sid = store_id_map[&(bid, idx)];
                    cur.fill(0);
                    cur[sid / 64] |= 1u64 << (sid % 64);
                } else {
                    for (wi, &word) in cur.iter().enumerate() {
                        let mut rem = word;
                        while rem != 0 {
                            let tz = rem.trailing_zeros() as usize;
                            let sid = wi * 64 + tz;
                            if sid == entry_bit {
                                if let Some(anchor) = entry_load_anchor {
                                    unite(&mut parent, anchor, cur_op);
                                } else {
                                    entry_load_anchor = Some(cur_op);
                                }
                            } else {
                                let s_op = op_index[&store_sites[sid]];
                                unite(&mut parent, s_op, cur_op);
                            }
                            rem &= rem - 1;
                        }
                    }
                }
            }
        }

        let mut web_ids = BTreeMap::<usize, usize>::new();
        for i in 0..ops.len() {
            let root = find(&mut parent, i);
            let next_id = web_ids.len();
            web_ids.entry(root).or_insert(next_id);
        }
        if web_ids.len() < 2 {
            continue;
        }
        split_count += web_ids.len();
        let base_name = default_stack_slot_name(off);
        for (i, &(bid, idx, _)) in ops.iter().enumerate() {
            let root = find(&mut parent, i);
            let web = web_ids[&root];
            let name = if web == 0 {
                base_name.clone()
            } else {
                format!("{base_name}_w{web}")
            };
            renames.push((bid, idx, name));
        }
    }

    for (bid, idx, name) in renames {
        if let Some(ptr) = zir.blocks[bid].insns[idx].inputs.first_mut()
            && ptr.space == Space::Stack
        {
            ptr.name = Some(name);
        }
    }

    split_count
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::{VarNode, ZirBlock, ZirInsn};

    #[test]
    fn splits_reused_stack_slot_into_disjoint_webs() {
        let slot_a = VarNode::stack(-0x10, 8);
        let slot_b = VarNode::stack(-0x10, 8);
        let mut func = ZirFunction {
            name: "reuse".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Store,
                        output: None,
                        inputs: vec![slot_a.clone(), VarNode::constant(1, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Load,
                        output: Some(VarNode::reg("w0", 4).with_version(1)),
                        inputs: vec![slot_a],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Store,
                        output: None,
                        inputs: vec![slot_b.clone(), VarNode::constant(2, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Load,
                        output: Some(VarNode::reg("x0", 8).with_version(1)),
                        inputs: vec![slot_b],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("x0", 8).with_version(1)],
                        note: None,
                    },
                ],
            }],
        };
        let splits = split_stack_slot_webs(&mut func);
        assert_eq!(splits, 2);
        assert_eq!(
            func.blocks[0].insns[0].inputs[0].name.as_deref(),
            Some("local_10")
        );
        assert_eq!(
            func.blocks[0].insns[1].inputs[0].name.as_deref(),
            Some("local_10")
        );
        assert_eq!(
            func.blocks[0].insns[2].inputs[0].name.as_deref(),
            Some("local_10_w1")
        );
        assert_eq!(
            func.blocks[0].insns[3].inputs[0].name.as_deref(),
            Some("local_10_w1")
        );
    }

    fn mk_x86_insn(
        address: u64,
        mnemonic: &str,
        operands: &str,
        flow: Flow,
        target: Option<u64>,
    ) -> Instruction {
        Instruction {
            address,
            size: 3,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow,
            target,
            data_target: None,
            structured: None,
            sleigh: None,
            delay_slots: 0,
            packet_flags: 0,
        }
    }

    #[test]
    fn x86_call_delta_preserves_sp_across_loop_backedge() {
        let b0 = [mk_x86_insn(0x1000, "sub", "esp, 0x20", Flow::Linear, None)];
        let b1 = [
            mk_x86_insn(0x1004, "push", "eax", Flow::Linear, None),
            mk_x86_insn(0x1005, "push", "ebx", Flow::Linear, None),
            mk_x86_insn(0x1006, "push", "ecx", Flow::Linear, None),
            mk_x86_insn(0x1007, "push", "edx", Flow::Linear, None),
            mk_x86_insn(0x1008, "call", "0x2000", Flow::Call, Some(0x2000)),
            mk_x86_insn(0x100d, "add", "esp, 0xc", Flow::Linear, None),
        ];
        let b2 = [mk_x86_insn(0x1010, "ret", "", Flow::Return, None)];
        let blocks: Vec<NativeBlock<'_>> = vec![
            (0x1000, &b0, vec![1]),
            (0x1004, &b1, vec![1, 2]),
            (0x1010, &b2, vec![]),
        ];
        let mut call_deltas = BTreeMap::new();
        call_deltas.insert(0x2000, 4);
        let frames = Frame::with_call_deltas(
            Architecture::X86,
            &blocks,
            &[],
            &call_deltas,
            &BTreeSet::new(),
        );
        assert_eq!(frames[1].sp_offset(), Some(-0x20));
        assert_eq!(frames[2].sp_offset(), Some(-0x20));
    }

    #[test]
    fn x86_noreturn_call_does_not_poison_fallthrough_sp() {
        let b0 = [
            mk_x86_insn(0x1000, "sub", "esp, 0x20", Flow::Linear, None),
            mk_x86_insn(0x1003, "cmp", "eax, 0", Flow::Linear, None),
        ];
        let b1 = [
            mk_x86_insn(0x1006, "push", "eax", Flow::Linear, None),
            mk_x86_insn(0x1007, "call", "0x9000", Flow::Call, Some(0x9000)),
            mk_x86_insn(0x100c, "nop", "", Flow::Linear, None),
        ];
        let b2 = [mk_x86_insn(0x1010, "ret", "", Flow::Return, None)];
        let blocks: Vec<NativeBlock<'_>> = vec![
            (0x1000, &b0, vec![1, 2]),
            (0x1006, &b1, vec![2]),
            (0x1010, &b2, vec![]),
        ];
        let mut noreturn = BTreeSet::new();
        noreturn.insert(0x9000);
        let frames =
            Frame::with_call_deltas(Architecture::X86, &blocks, &[], &BTreeMap::new(), &noreturn);
        assert_eq!(frames[2].sp_offset(), Some(-0x20));
    }

    #[test]
    fn x86_indirect_sret_call_preserves_sp_across_loop_backedge() {
        let b0 = [mk_x86_insn(0x1000, "sub", "esp, 0x20", Flow::Linear, None)];
        let b1 = [
            mk_x86_insn(0x1004, "sub", "esp, 8", Flow::Linear, None),
            mk_x86_insn(0x1007, "push", "eax", Flow::Linear, None),
            mk_x86_insn(0x1008, "push", "ebx", Flow::Linear, None),
            mk_x86_insn(0x1009, "push", "ecx", Flow::Linear, None),
            mk_x86_insn(0x100a, "push", "edx", Flow::Linear, None),
            mk_x86_insn(0x100b, "push", "ebp", Flow::Linear, None),
            mk_x86_insn(0x100c, "push", "esi", Flow::Linear, None),
            mk_x86_insn(0x100d, "call", "[eax]", Flow::Call, None),
            mk_x86_insn(0x100f, "add", "esp, 0x1c", Flow::Linear, None),
        ];
        let b2 = [mk_x86_insn(0x1012, "ret", "", Flow::Return, None)];
        let blocks: Vec<NativeBlock<'_>> = vec![
            (0x1000, &b0, vec![1]),
            (0x1004, &b1, vec![1, 2]),
            (0x1012, &b2, vec![]),
        ];
        let frames = Frame::with_call_deltas(
            Architecture::X86,
            &blocks,
            &[],
            &BTreeMap::new(),
            &BTreeSet::new(),
        );
        assert_eq!(frames[1].sp_offset(), Some(-0x20));
        assert_eq!(frames[2].sp_offset(), Some(-0x20));
    }

    #[test]
    fn does_not_split_slots_inside_escaping_stack_aggregate() {
        let mut func = ZirFunction {
            name: "agg".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Store,
                            output: None,
                            inputs: vec![VarNode::stack(-0x30, 8), VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Store,
                            output: None,
                            inputs: vec![VarNode::stack(-0x28, 8), VarNode::constant(2, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![],
                    successors: vec![1],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Store,
                            output: None,
                            inputs: vec![VarNode::stack(-0x28, 8), VarNode::constant(3, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Copy,
                            output: Some(VarNode::reg("rdi", 8)),
                            inputs: vec![VarNode::stack(-0x30, 8)],
                            note: Some("addr_of".into()),
                        },
                    ],
                    predecessors: vec![0],
                    successors: vec![],
                },
            ],
        };
        assert_eq!(split_stack_slot_webs(&mut func), 0);
        assert_eq!(
            func.blocks[0].insns[1].inputs[0].name.as_deref(),
            Some("local_28")
        );
        assert_eq!(
            func.blocks[1].insns[0].inputs[0].name.as_deref(),
            Some("local_28")
        );
    }
}
