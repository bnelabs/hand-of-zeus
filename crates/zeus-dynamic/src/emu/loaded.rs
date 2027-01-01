use super::*;

pub(super) fn chk_stub(
    family: &str,
    addr: u64,
    arch: Architecture,
    format: &'static str,
) -> Option<CallStub> {
    // Callers may hand us the canonical name with one leading underscore
    // (the glibc `__strcpy_chk` spelling); normalise before matching.
    let family = family.trim_start_matches('_');
    let arg = move |emu: &ZirEmulator, idx: usize| -> u64 {
        abi_arg_reg(arch, format, idx)
            .map(|r| emu.get_reg(r))
            .unwrap_or(0)
    };
    let function = family.to_string();
    let record = move |emu: &mut ZirEmulator| {
        emu.chk_fail = Some(ChkFail {
            function: function.clone(),
            address: addr,
        });
    };
    match family {
        "strcpy_chk" | "stpcpy_chk" => Some(Arc::new(move |emu| {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            let dst_len = arg(emu, 2);
            let mut len = 0u64;
            while len < 65_536 && emu.read_byte(src.wrapping_add(len)) != 0 {
                len += 1;
            }
            if len > dst_len {
                record(emu);
            }
            let mut buf = vec![0u8; len as usize + 1];
            for i in 0..len {
                buf[i as usize] = emu.read_byte(src.wrapping_add(i));
            }
            emu.write_memory(dst, &buf);
            dst
        })),
        "strncpy_chk" => Some(Arc::new(move |emu| {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
            let src_len_bound = arg(emu, 3);
            let mut len = 0u64;
            while len < 65_536 && emu.read_byte(src.wrapping_add(len)) != 0 {
                len += 1;
            }
            if len > src_len_bound {
                record(emu);
            }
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
        "strcat_chk" => Some(Arc::new(move |emu| {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            let dst_len = arg(emu, 2);
            let mut dst_used = 0u64;
            while dst_used < 65_536 && emu.read_byte(dst.wrapping_add(dst_used)) != 0 {
                dst_used += 1;
            }
            let mut src_len = 0u64;
            while src_len < 65_536 && emu.read_byte(src.wrapping_add(src_len)) != 0 {
                src_len += 1;
            }
            if dst_used.saturating_add(src_len) > dst_len {
                record(emu);
            }
            let mut buf = Vec::new();
            for i in 0..src_len {
                buf.push(emu.read_byte(src.wrapping_add(i)));
            }
            buf.push(0);
            emu.write_memory(dst.wrapping_add(dst_used), &buf);
            dst
        })),
        "memcpy_chk" | "memmove_chk" => Some(Arc::new(move |emu| {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
            let dst_len = arg(emu, 3);
            if (n as u64) > dst_len {
                record(emu);
            }
            let buf = emu.read_memory(src, n);
            emu.write_memory(dst, &buf);
            dst
        })),
        _ => None,
    }
}

/// Overflow evidence recorded by a fortified `*__chk` call stub.
#[derive(Clone, Debug)]
pub struct ChkFail {
    pub function: String,
    pub address: u64,
}

pub(super) fn lift_analysis_fn_code(
    analysis: &Analysis,
    address: u64,
    name: &str,
    max_insns: usize,
) -> Result<ZirFunction, String> {
    if analysis.layout.architecture == Architecture::Wasm
        && let Some(wasm) = analysis.layout.wasm.as_deref()
        && let Some(wf) = wasm.func_by_va(address)
    {
        let start_idx = analysis
            .instructions
            .partition_point(|ins| ins.address < wf.va);
        let end_idx = analysis
            .instructions
            .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
        if end_idx > start_idx
            && analysis.instructions[start_idx..end_idx]
                .iter()
                .all(|ins| ins.sleigh.is_none())
        {
            return Ok(zeus_ir::lift_wasm_function(
                name,
                address,
                &analysis.instructions[start_idx..end_idx],
                wasm,
            ));
        }
    }
    let function = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let body = analysis.function_body(function, max_insns)?;
    if analysis.layout.architecture == Architecture::Wasm
        && body.instructions.iter().all(|ins| ins.sleigh.is_none())
    {
        let default_wasm = zeus_core::arch::WasmModuleInfo::default();
        let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
        return Ok(zeus_ir::lift_wasm_function(
            name,
            address,
            &body.instructions,
            wasm,
        ));
    }
    let arch_at = analysis.layout.architecture_at(address);
    let blocks = body.graph.native_blocks(&body.instructions);
    Ok(lift_blocks(&function.name, arch_at, &blocks))
}

/// Lift any recognized function inside an `Analysis` into a `ZirFunction` CFG.
pub fn lift_analysis_function(analysis: &Analysis, address: u64) -> Result<ZirFunction, String> {
    let function = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    lift_analysis_fn_code(analysis, address, &function.name, 24_000)
}

pub(super) fn collect_return_pcs(
    architecture: Architecture,
    instructions: &[zeus_arch::decode::Instruction],
) -> BTreeMap<u64, u64> {
    if architecture != Architecture::Hexagon {
        return instructions
            .iter()
            .filter_map(|row| {
                (row.flow == Flow::Call)
                    .then_some((row.address, row.address.saturating_add(u64::from(row.size))))
            })
            .collect();
    }
    let mut out = BTreeMap::new();
    let mut i = 0usize;
    while i < instructions.len() {
        let mut pkt_end = i;
        if instructions[i].packet_flags != 0 {
            while pkt_end + 1 < instructions.len()
                && (instructions[pkt_end].packet_flags & PKT_END) == 0
                && instructions[pkt_end]
                    .address
                    .saturating_add(u64::from(instructions[pkt_end].size))
                    == instructions[pkt_end + 1].address
            {
                pkt_end += 1;
            }
        }
        let next_pkt_pc = instructions[pkt_end]
            .address
            .saturating_add(u64::from(instructions[pkt_end].size));
        for row in &instructions[i..=pkt_end] {
            if row.flow == Flow::Call {
                out.insert(row.address, next_pkt_pc);
            }
        }
        i = pkt_end + 1;
    }
    out
}

#[derive(Clone)]
pub(super) struct LoadedFunction {
    pub(super) code: ZirFunction,
    pub(super) blocks: BTreeMap<u64, usize>,
    pub(super) return_pcs: BTreeMap<u64, u64>,
    pub(super) epoch: u64,
}

impl LoadedFunction {
    pub(super) fn from_instructions(
        name: &str,
        architecture: Architecture,
        instructions: &[zeus_arch::decode::Instruction],
        track_call_sites: bool,
        epoch: u64,
    ) -> Result<Self, String> {
        let code = if architecture == Architecture::Wasm
            && instructions.iter().all(|ins| ins.sleigh.is_none())
        {
            let default_wasm = zeus_core::arch::WasmModuleInfo::default();
            let entry = instructions.first().map_or(0, |i| i.address);
            zeus_ir::lift_wasm_function(name, entry, instructions, &default_wasm)
        } else {
            let graph = zeus_analysis::analysis::Graph::from_rows(instructions, &[], 0, 3_000)
                .map_err(str::to_owned)?;
            let blocks = graph.native_blocks(instructions);
            lift_blocks(name, architecture, &blocks)
        };
        let blocks = code
            .blocks
            .iter()
            .map(|block| (block.start_address, block.id))
            .collect();
        let return_pcs = if track_call_sites {
            collect_return_pcs(architecture, instructions)
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            code,
            blocks,
            return_pcs,
            epoch,
        })
    }

    pub(super) fn load(
        analysis: &Analysis,
        address: u64,
        track_call_sites: bool,
        detached_entry: bool,
    ) -> Result<Self, String> {
        let known = analysis
            .function(address)
            .filter(|function| function.start == address);
        let (name, body) = if let Some(function) = known {
            (
                function.name.as_str(),
                analysis.function_body(function, 24_000)?,
            )
        } else if detached_entry {
            let body = analysis.detached_function_body(address, 8192)?;
            if body.instructions.is_empty()
                || body
                    .instructions
                    .binary_search_by_key(&address, |r| r.address)
                    .ok()
                    .and_then(|i| body.instructions.get(i))
                    .is_none_or(|r| r.mnemonic == ".byte")
            {
                return Err(format!(
                    "The function entry at 0x{address:X} has not been decoded."
                ));
            }
            ("metadata_entry", body)
        } else {
            return Err(format!("No recognized function at 0x{address:X}."));
        };
        let code = if analysis.layout.architecture == Architecture::Wasm
            && body.instructions.iter().all(|ins| ins.sleigh.is_none())
        {
            let default_wasm = zeus_core::arch::WasmModuleInfo::default();
            let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
            if let Some(wf) = wasm.func_by_va(address) {
                let start_idx = analysis
                    .instructions
                    .partition_point(|ins| ins.address < wf.va);
                let end_idx = analysis
                    .instructions
                    .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
                let slice = if end_idx > start_idx {
                    &analysis.instructions[start_idx..end_idx]
                } else {
                    &body.instructions[..]
                };
                zeus_ir::lift_wasm_function(name, address, slice, wasm)
            } else {
                zeus_ir::lift_wasm_function(name, address, &body.instructions, wasm)
            }
        } else {
            let blocks = body.graph.native_blocks(&body.instructions);
            lift_blocks(name, analysis.layout.architecture_at(address), &blocks)
        };
        let blocks = code
            .blocks
            .iter()
            .map(|block| (block.start_address, block.id))
            .collect();
        let return_pcs = if track_call_sites {
            collect_return_pcs(analysis.layout.architecture_at(address), &body.instructions)
        } else {
            BTreeMap::new()
        };
        Ok(Self {
            code,
            blocks,
            return_pcs,
            epoch: 0,
        })
    }

    pub(super) fn load_from_ram(
        emu: &ZirEmulator,
        page_is_executable: &dyn Fn(u64) -> bool,
        address: u64,
        track_call_sites: bool,
        epoch: u64,
    ) -> Result<Self, String> {
        let mut decoder = zeus_arch::decode::Decoder::new(emu.architecture, emu.endian)?
            .with_code_endian(emu.code_endian);
        let mut decoded = BTreeMap::<u64, zeus_arch::decode::Instruction>::new();
        let mut work = vec![address];
        let max_insns = 256usize;
        while let Some(start) = work.pop() {
            if decoded.len() >= max_insns || decoded.contains_key(&start) {
                continue;
            }
            let mut pc = start;
            let mut pkt_stop_fallthrough = false;
            for _ in 0..max_insns {
                if decoded.len() >= max_insns || decoded.contains_key(&pc) {
                    break;
                }
                if !page_is_executable(pc) {
                    break;
                }
                let buf = emu.read_code_memory(pc, 15);
                let Some(insn) = decoder.decode_one(&buf, pc) else {
                    break;
                };
                if insn.size == 0 {
                    break;
                }
                let unit = emu.addr_unit();
                let next = pc.saturating_add(u64::from(insn.size).div_ceil(unit));
                if let Some(target) = insn.target
                    && matches!(insn.flow, Flow::Jump | Flow::Conditional)
                {
                    work.push(target);
                }
                let is_pkt_end = emu.architecture != Architecture::Hexagon
                    || insn.packet_flags == 0
                    || (insn.packet_flags & PKT_END) != 0;
                pkt_stop_fallthrough |= matches!(insn.flow, Flow::Jump | Flow::Return);
                decoded.insert(pc, insn);
                if is_pkt_end {
                    let stop = pkt_stop_fallthrough;
                    pkt_stop_fallthrough = false;
                    if stop {
                        break;
                    }
                }
                pc = next;
            }
        }
        let has_entry = decoded.contains_key(&address);
        let instructions: Vec<_> = decoded.into_values().collect();
        if !has_entry {
            return Err(format!("Could not decode dynamic code at 0x{address:X}."));
        }
        Self::from_instructions(
            "dynamic_code",
            emu.architecture,
            &instructions,
            track_call_sites,
            epoch,
        )
    }

    pub(super) fn position(&self, address: u64) -> Option<(usize, usize)> {
        self.blocks.get(&address).map(|&id| (id, 0)).or_else(|| {
            self.code.blocks.iter().find_map(|block| {
                block
                    .insns
                    .iter()
                    .position(|insn| insn.address == address)
                    .map(|index| (block.id, index))
            })
        })
    }
}

pub(super) struct CallFrame {
    pub(super) func_addr: u64,
    pub(super) return_to: ReturnDestination,
    pub(super) saved_temps: BTreeMap<u64, u64>,
    pub(super) saved_temp_high_halves: BTreeMap<u64, u64>,
    pub(super) saved_temp_upper_lanes: BTreeMap<u64, [u64; 6]>,
    pub(super) entry_sp: Option<u64>,
    pub(super) resume_pc: Option<u64>,
    pub(super) caller_sp: Option<u64>,
    pub(super) windows: Option<windows_seh::Registers>,
    pub(super) posix_saved: Option<posix_runtime::SavedRegs>,
    pub(super) saved_wasm_locals: BTreeMap<String, u64>,
    pub(super) saved_wasm_local_high_halves: BTreeMap<String, u64>,
    pub(super) irq_saved_cpu: Option<CpuState>,
}

pub(super) enum ReturnDestination {
    Native {
        block_id: usize,
        insn_idx: usize,
        output: Option<VarNode>,
    },
    CppCatch(Box<windows_seh::CppCatch>),
}

impl CallFrame {
    pub(super) fn cpp_catch(&self) -> Option<&windows_seh::CppCatch> {
        match &self.return_to {
            ReturnDestination::CppCatch(catch) => Some(catch),
            ReturnDestination::Native { .. } => None,
        }
    }

    pub(super) fn restore_locals(&mut self, emu: &mut ZirEmulator) {
        emu.temps = std::mem::take(&mut self.saved_temps);
        emu.temp_high_halves = std::mem::take(&mut self.saved_temp_high_halves);
        emu.temp_upper_lanes = std::mem::take(&mut self.saved_temp_upper_lanes);
        emu.entry_sp = self.entry_sp;
        if !self.saved_wasm_locals.is_empty() || !self.saved_wasm_local_high_halves.is_empty() {
            emu.restore_wasm_locals(
                std::mem::take(&mut self.saved_wasm_locals),
                std::mem::take(&mut self.saved_wasm_local_high_halves),
            );
        }
    }

    pub(super) fn unwind_to(emu: &mut ZirEmulator, callers: &mut Vec<Self>, depth: usize) {
        if let Some(frame) = callers.get_mut(depth) {
            frame.restore_locals(emu);
        }
        callers.truncate(depth);
    }
}

#[derive(Clone, Debug)]
pub(super) struct ShadowCallFrame {
    pub(super) expected_ret_pc: u64,
    pub(super) saved_lr_slots: BTreeSet<u64>,
}
