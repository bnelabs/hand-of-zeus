//! Entry-relative stack and frame pointer facts on the native control-flow graph.

use std::collections::{BTreeMap, VecDeque};
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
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
            for row in *rows {
                if let Some(handlers) = exceptional.get(&row.address) {
                    for &handler in handlers {
                        propagate(handler, state);
                    }
                }
                state = state.after(arch, row);
            }
            for &successor in successors {
                propagate(successor, state);
            }
        }
        incoming
            .into_iter()
            .map(Option::unwrap_or_default)
            .collect()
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

    pub fn relative_offset(self, arch: Architecture, register: &str, offset: i64) -> Option<i64> {
        self.value(arch, register)?.checked_add(offset)
    }

    pub fn after(mut self, arch: Architecture, row: &Instruction) -> Self {
        let op = row.mnemonic.trim_end_matches(".w");
        if matches!(
            op,
            ".byte" | "syscall" | "sysenter" | "int" | "svc" | "hvc" | "smc" | "ecall"
        ) {
            return Self::default();
        }
        if row.flow != Flow::Linear {
            if arch == Architecture::X86 && row.flow == Flow::Call {
                self.sp = None;
            }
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
            && matches!(op, "push" | "pop" | "vpush" | "vpop")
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
        let value = match op {
            "mov" | "mv" | "c.mv" => self.value(arch, source),
            "lea" if intel => source
                .find('[')
                .and_then(|start| intel_base(&source[start..]))
                .and_then(|(reg, offset)| self.relative_offset(arch, reg, offset)),
            "add" | "sub" | "adds" | "subs" | "addi" | "addiu" | "daddiu" | "c.addi"
            | "c.addi16sp" => {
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

pub(crate) fn registers(arch: Architecture) -> (&'static str, Option<&'static str>) {
    match arch {
        Architecture::Arm64 => ("sp", Some("x29")),
        Architecture::Arm | Architecture::Thumb => ("sp", None),
        Architecture::X86 => ("esp", Some("ebp")),
        Architecture::X86_64 => ("rsp", Some("rbp")),
        Architecture::RiscV32 | Architecture::RiscV64 => ("sp", Some("s0")),
        Architecture::Mips32 | Architecture::Mips64 => ("$sp", Some("$fp")),
        Architecture::M68k => ("a7", Some("a6")),
        Architecture::PowerPc32 | Architecture::PowerPc64 => ("r1", Some("r31")),
        Architecture::CellSpu => ("r1", None),
        Architecture::SuperH => ("r15", Some("r14")),
        Architecture::Xtensa => ("a1", Some("a15")),
        Architecture::TriCore => ("a10", None),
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
