use super::lift::{Operands, add_offset, integer};
use std::collections::VecDeque;
use zeus_analysis::analysis::Graph;
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::Architecture;

#[derive(Clone, Copy, Default, PartialEq, Eq)]
pub struct Frame {
    sp: Option<i64>,
    fp: Option<i64>,
}

impl Frame {
    pub fn at_blocks(arch: Architecture, instructions: &[Instruction], graph: &Graph) -> Vec<Self> {
        let mut incoming = vec![None; graph.nodes.len()];
        incoming[0] = Some(Self {
            sp: Some(0),
            fp: None,
        });
        let mut queue = VecDeque::from([0]);
        while let Some(index) = queue.pop_front() {
            let state = incoming[index].expect("queued block has a frame");
            let outgoing = instructions[graph.nodes[index].instructions.clone()]
                .iter()
                .fold(state, |state, row| state.after(arch, row));
            let first = graph.edges.partition_point(|edge| edge.from < index);
            for edge in graph.edges[first..]
                .iter()
                .take_while(|edge| edge.from == index)
            {
                let merged = incoming[edge.to].map_or(outgoing, |old| Self {
                    sp: old.sp.filter(|_| old.sp == outgoing.sp),
                    fp: old.fp.filter(|_| old.fp == outgoing.fp),
                });
                if incoming[edge.to] != Some(merged) {
                    incoming[edge.to] = Some(merged);
                    queue.push_back(edge.to);
                }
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
            reg if fp == Some(reg) => self.fp,
            _ => None,
        }
    }

    pub fn address(self, arch: Architecture, register: &str, offset: i64) -> String {
        if let Some(relative) = self
            .value(arch, register)
            .and_then(|value| value.checked_add(offset))
        {
            add_offset("entry_sp", relative)
        } else {
            add_offset(register, offset)
        }
    }

    pub fn after(mut self, arch: Architecture, row: &Instruction) -> Self {
        if row.mnemonic == ".byte" {
            return Self::default();
        }
        if row.flow != Flow::Linear {
            if arch == Architecture::X86 && row.flow == Flow::Call {
                self.sp = None;
            }
            return self;
        }
        let args = Operands::new(&row.operands);
        let op = row.mnemonic.as_str();
        let (sp, fp) = registers(arch);
        let dest = args.get(0);
        let source = args.get(1);
        let intel = matches!(arch, Architecture::X86 | Architecture::X86_64);
        let riscv = matches!(arch, Architecture::RiscV32 | Architecture::RiscV64);
        if intel {
            let word = if arch == Architecture::X86_64 { 8 } else { 4 };
            match op {
                "push" | "pop" => {
                    let count = if super::lift::x86_width(dest) == Some(16) {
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
            let mut operands = args.parts.iter().copied().peekable();
            while let Some(part) = operands.next() {
                let address = part.trim_end_matches('!');
                let Some(inner) = address
                    .strip_prefix('[')
                    .and_then(|address| address.strip_suffix(']'))
                else {
                    continue;
                };
                let components = Operands::new(inner);
                let base = components.get(0);
                let delta = if part.ends_with('!') {
                    Some(integer(components.get(1)))
                } else {
                    operands.peek().map(|offset| integer(offset))
                };
                if let Some(delta) = delta {
                    let value = delta.and_then(|delta| self.value(arch, base)?.checked_add(delta));
                    self.set(arch, base, value);
                }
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
        let value = match op.trim_end_matches(".w") {
            "mov" | "mv" | "c.mv" => self.value(arch, source),
            "lea" if intel => intel_base(source)
                .and_then(|(reg, offset)| self.value(arch, reg)?.checked_add(offset)),
            "add" | "sub" | "adds" | "subs" | "addi" | "c.addi" | "c.addi16sp" => {
                let (reg, imm) = if args.parts.len() == 2 {
                    (dest, source)
                } else {
                    (source, args.get(2))
                };
                integer(imm).and_then(|imm| {
                    let origin = self.value(arch, reg)?;
                    if args.parts.len() > 3 {
                        return None;
                    }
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
        } else if fp == Some(register) {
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
                "w29" | "fp" => self.fp = None,
                _ => {}
            },
            _ => {}
        }
    }
}

fn registers(arch: Architecture) -> (&'static str, Option<&'static str>) {
    match arch {
        Architecture::Arm64 => ("sp", Some("x29")),
        Architecture::Arm | Architecture::Thumb => ("sp", None),
        Architecture::X86 => ("esp", Some("ebp")),
        Architecture::X86_64 => ("rsp", Some("rbp")),
        Architecture::RiscV32 | Architecture::RiscV64 => ("sp", Some("s0")),
        Architecture::Mips32 | Architecture::Mips64 => ("$sp", Some("$fp")),
        Architecture::Avr | Architecture::Other(_) => ("", None),
    }
}

pub fn intel_base(address: &str) -> Option<(&str, i64)> {
    let start = address.strip_prefix('[')?;
    let inner = start.strip_suffix(']')?.trim();
    if let Some(index) = inner.find(['+', '-']) {
        let base = inner[..index].trim();
        let offset = integer(inner[index..].trim().trim_start_matches('+').trim())?;
        Some((base, offset))
    } else {
        Some((inner, 0))
    }
}
