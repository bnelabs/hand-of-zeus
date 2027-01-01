use super::*;

impl ZirEmulator {
    pub(super) fn check_post_step_faults(&mut self, insn: &ZirInsn) -> Option<EmuStopReason> {
        let mon = self.fault_monitor.as_ref()?;
        if mon.stack_min < mon.stack_max {
            let sp = self.get_reg(stack_register(self.architecture));
            if sp < mon.stack_min {
                let evt = crate::mmio_model::FaultEvent {
                    kind: crate::mmio_model::FaultKind::StackOverflow,
                    pc: insn.address,
                    fault_addr: Some(sp),
                    step: self.step_count,
                    detail: format!(
                        "Stack overflow: SP=0x{sp:X} < 0x{:X} at PC 0x{:X}",
                        mon.stack_min, insn.address
                    ),
                };
                self.recorded_faults.push(evt.clone());
                return Some(EmuStopReason::Halted(evt.detail));
            }
            if sp > mon.stack_max {
                let evt = crate::mmio_model::FaultEvent {
                    kind: crate::mmio_model::FaultKind::StackUnderflow,
                    pc: insn.address,
                    fault_addr: Some(sp),
                    step: self.step_count,
                    detail: format!(
                        "Stack underflow: SP=0x{sp:X} > 0x{:X} at PC 0x{:X}",
                        mon.stack_max, insn.address
                    ),
                };
                self.recorded_faults.push(evt.clone());
                return Some(EmuStopReason::Halted(evt.detail));
            }
        }
        if mon.check_shadow_stack
            && insn.op == Op::Load
            && insn
                .output
                .as_ref()
                .and_then(|o| o.name.as_deref())
                .is_some_and(|n| n.eq_ignore_ascii_case("pc"))
            && let Some(top) = self.shadow_call_stack.last()
            && top.expected_ret_pc != 0
        {
            let loaded_pc = self.get_reg("pc");
            if (loaded_pc & !1) != (top.expected_ret_pc & !1) {
                let evt = crate::mmio_model::FaultEvent {
                    kind: crate::mmio_model::FaultKind::ReturnAddressCorruption,
                    pc: insn.address,
                    fault_addr: Some(loaded_pc),
                    step: self.step_count,
                    detail: format!(
                        "Popped corrupted PC=0x{loaded_pc:X} (expected 0x{:X}) at PC 0x{:X}",
                        top.expected_ret_pc, insn.address
                    ),
                };
                self.recorded_faults.push(evt.clone());
                return Some(EmuStopReason::Halted(evt.detail));
            }
        }
        None
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_interprocedurally_with_images(
        &mut self,
        analysis: &Analysis,
        extra: &[&Analysis],
        entry_addr: u64,
        max_call_depth: usize,
        windows: Option<&windows_seh::Runtime<'_>>,
        posix: Option<&posix_runtime::PosixRuntime<'_>>,
        funclet: bool,
        mut escaped: Option<&mut Option<windows_seh::Exception>>,
    ) -> Result<EmuStopReason, String> {
        let mut funcs = if self.cached_functions_enabled {
            std::mem::take(&mut self.cached_functions)
        } else {
            BTreeMap::<u64, LoadedFunction>::new()
        };
        let posix_invocation_id = posix.map_or(0, |rt| rt.next_invocation_id());
        let has_x64_return_slot = self.architecture == Architecture::X86_64;
        let track_call_sites = has_x64_return_slot || posix.is_some();
        let analysis_at = |address| {
            if let Some(runtime) = windows {
                return runtime.analysis(address);
            }
            if analysis.layout.section(address).is_some() {
                return Some(analysis);
            }
            extra
                .iter()
                .copied()
                .find(|img| img.layout.section(address).is_some())
        };
        let is_decoded_entry = |target| {
            windows.is_none()
                && posix.is_none()
                && analysis_at(target).is_some_and(|image| {
                    image.layout.section(target).is_some_and(|s| s.executable)
                        && image
                            .instruction_index(target)
                            .and_then(|index| image.decode_instruction_at_index(index))
                            .is_some_and(|row| row.address == target && row.mnemonic != ".byte")
                })
        };
        let detached_entry = |emu: &Self, target| {
            let recognized = analysis_at(target).is_some_and(|image| {
                image
                    .function(target)
                    .is_some_and(|function| function.start == target)
                    && image.layout.section(target).is_some_and(|section| {
                        section.executable
                            && !section.name.contains("stubs")
                            && !section.name.starts_with(".plt")
                    })
            });
            if recognized {
                Some(false)
            } else if windows.is_some_and(|runtime| {
                runtime.relocated_entry(target) || runtime.executable_entry(target)
            }) || posix.is_some_and(|runtime| {
                runtime
                    .memory
                    .page_is_executable(target, emu.stack_base, emu.heap_cursor)
            }) || (matches!(
                emu.architecture,
                Architecture::TriCore
                    | Architecture::Rh850
                    | Architecture::Hcs12
                    | Architecture::C166
                    | Architecture::Rx
                    | Architecture::TiC28x
                    | Architecture::GtmMcs
                    | Architecture::Rl78
            ) && is_decoded_entry(target))
                || ((emu.mmio_engine.is_some() || emu.fault_monitor.is_some())
                    && windows.is_none()
                    && posix.is_none()
                    && analysis_at(target).is_some_and(|image| {
                        image.layout.section(target).is_some_and(|section| {
                            section.executable
                                && image.layout.contains_file_address(section, target)
                        })
                    }))
                || (emu.track_wx_unpack && emu.ram_overlay.is_written(target))
                || (windows.is_none() && posix.is_none() && emu.ram_overlay.is_written(target))
            {
                Some(true)
            } else {
                None
            }
        };
        let cache_function = |emu: &Self,
                              address: u64,
                              funcs: &mut BTreeMap<u64, LoadedFunction>,
                              metadata_entry: bool|
         -> Result<(), String> {
            let epoch = windows
                .map(|runtime| runtime.memory.code_epoch())
                .or_else(|| posix.map(|runtime| runtime.memory.code_epoch()))
                .unwrap_or(emu.code_epoch);
            let bank_switched = emu
                .backing
                .as_ref()
                .is_some_and(|space| space.active_code_bank_at(address).is_some());
            let raw_smc =
                (windows.is_none() && posix.is_none() && emu.ram_overlay.is_written(address))
                    || (emu.track_wx_unpack && emu.ram_overlay.is_written(address))
                    || analysis_at(address)
                        .and_then(|img| img.function(address))
                        .is_some_and(|f| emu.has_code_patch_in_range(f.start, f.end))
                    || emu.has_code_patch_in_range(address, address.saturating_add(1));
            let overridden = windows.is_some_and(|r| r.memory.is_overridden(address))
                || posix.is_some_and(|r| r.memory.is_overridden(address));
            let stale = funcs.get(&address).is_some_and(|loaded| {
                loaded.epoch != epoch
                    && (loaded.epoch != 0 || overridden || bank_switched || raw_smc)
            });
            if stale {
                funcs.remove(&address);
            }
            if let std::collections::btree_map::Entry::Vacant(entry) = funcs.entry(address) {
                if bank_switched || raw_smc {
                    let is_exec = |addr| {
                        emu.ram_overlay.is_written(addr)
                            || emu.has_code_patch_in_range(addr, addr.saturating_add(1))
                            || emu.backing.as_ref().is_some_and(|space| {
                                space
                                    .active_code_bank_at(addr)
                                    .is_some_and(|b| b.executable)
                                    || space
                                        .segment_at(addr)
                                        .is_some_and(|s| s.permissions.execute)
                            })
                    };
                    entry.insert(LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        address,
                        track_call_sites,
                        epoch,
                    )?);
                } else if let Some(runtime) = windows
                    && (overridden || analysis_at(address).is_none())
                    && runtime
                        .memory
                        .page_is_executable(address, emu.stack_base, emu.heap_cursor)
                {
                    let is_exec = |addr| {
                        runtime
                            .memory
                            .page_is_executable(addr, emu.stack_base, emu.heap_cursor)
                    };
                    entry.insert(LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        address,
                        track_call_sites,
                        epoch,
                    )?);
                } else if let Some(runtime) = posix
                    && (overridden
                        || analysis_at(address)
                            .and_then(|a| a.function(address))
                            .is_none())
                    && runtime
                        .memory
                        .page_is_executable(address, emu.stack_base, emu.heap_cursor)
                {
                    let is_exec = |addr| {
                        runtime
                            .memory
                            .page_is_executable(addr, emu.stack_base, emu.heap_cursor)
                    };
                    entry.insert(LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        address,
                        track_call_sites,
                        epoch,
                    )?);
                } else {
                    let analysis = analysis_at(address)
                        .ok_or_else(|| format!("No mapped image for 0x{address:X}."))?;
                    entry.insert(LoadedFunction::load(
                        analysis,
                        address,
                        track_call_sites,
                        metadata_entry,
                    )?);
                }
            }
            Ok(())
        };

        cache_function(self, entry_addr, &mut funcs, funclet)?;
        if funcs[&entry_addr].code.blocks.is_empty() {
            return Ok(EmuStopReason::Halted(
                "Function has no basic blocks.".into(),
            ));
        }
        self.enter_root_frame();
        if self
            .fault_monitor
            .as_ref()
            .is_some_and(|m| m.check_shadow_stack)
        {
            self.shadow_call_stack.clear();
            let link_reg = match self.architecture {
                Architecture::TriCore => "a11",
                Architecture::Rh850 | Architecture::Hexagon => "r31",
                Architecture::Arm64 => "x30",
                _ => "lr",
            };
            let ret_pc = self.get_reg(link_reg);
            self.shadow_call_stack.push(ShadowCallFrame {
                expected_ret_pc: ret_pc,
                saved_lr_slots: BTreeSet::new(),
            });
        }

        let resume_windows_frame =
            |emu: &mut Self,
             runtime: &windows_seh::Runtime<'_>,
             callers: &mut Vec<CallFrame>,
             funcs: &mut BTreeMap<u64, LoadedFunction>,
             function,
             target: windows_seh::ResumeTarget| {
                let rip = target.rip;
                let overridden = runtime.memory.is_overridden(rip);
                let dynamic_epoch = runtime.memory.code_epoch();
                if target.rsp_changed
                    && let Some(depth) = callers.iter().rposition(|frame| {
                        frame.caller_sp == Some(target.new_rsp)
                            && (frame.resume_pc == Some(rip)
                                || (!overridden
                                    && funcs
                                        .get(&frame.func_addr)
                                        .is_some_and(|func| func.position(rip).is_some())))
                    })
                {
                    callers.truncate(depth + 1);
                    let mut frame = callers.pop().expect("depth in bounds");
                    frame.restore_locals(emu);
                    if frame.resume_pc == Some(rip)
                        && let ReturnDestination::Native {
                            block_id, insn_idx, ..
                        } = frame.return_to
                    {
                        return Ok((frame.func_addr, block_id, insn_idx));
                    }
                    if let Some((block, index)) = funcs
                        .get(&frame.func_addr)
                        .filter(|func| {
                            func.epoch == dynamic_epoch || (!overridden && func.epoch == 0)
                        })
                        .and_then(|func| func.position(rip))
                    {
                        return Ok((frame.func_addr, block, index));
                    }
                }
                if !target.rsp_changed
                    && !target.rbp_changed
                    && let Some((block, index)) = funcs
                        .get(&function)
                        .filter(|func| {
                            func.epoch == dynamic_epoch || (!overridden && func.epoch == 0)
                        })
                        .and_then(|func| func.position(rip))
                {
                    return Ok((function, block, index));
                }
                if !runtime.executable_entry(rip)
                    && !runtime.shared_runtime_frame(function, rip)
                    && !runtime
                        .memory
                        .page_is_executable(rip, emu.stack_base, emu.heap_cursor)
                {
                    return Err(EmuStopReason::UnhandledWindowsException {
                        code: 0xc000_0005,
                        address: rip,
                    });
                }
                cache_function(emu, rip, funcs, true).map_err(|error| {
                    EmuStopReason::Halted(format!(
                        "Could not lift Windows continuation at 0x{rip:X}. {error}"
                    ))
                })?;
                let (block, index) = funcs[&rip]
                    .position(rip)
                    .ok_or(EmuStopReason::UnresolvedBranch(rip))?;
                // The detached body uses the restored stack pointer as its frame origin.
                emu.temps.clear();
                emu.temp_high_halves.clear();
                emu.temp_upper_lanes.clear();
                emu.entry_sp = Some(emu.get_reg("rsp"));
                Ok((rip, block, index))
            };
        let resume = |emu: &mut Self,
                      mut caller: CallFrame,
                      callers: &mut Vec<CallFrame>,
                      funcs: &mut BTreeMap<_, LoadedFunction>,
                      value| {
            caller.restore_locals(emu);
            if let Some(saved_cpu) = caller.irq_saved_cpu.take() {
                emu.cpu = saved_cpu;
                emu.entry_sp = caller.entry_sp;
                if emu
                    .fault_monitor
                    .as_ref()
                    .is_some_and(|m| m.check_shadow_stack)
                    && emu.shadow_call_stack.len() > 1
                {
                    emu.shadow_call_stack.pop();
                }
                return match caller.return_to {
                    ReturnDestination::Native {
                        block_id, insn_idx, ..
                    } => Ok((caller.func_addr, block_id, insn_idx)),
                    ReturnDestination::CppCatch(_) => Ok((caller.func_addr, 0, 0)),
                };
            }
            if emu
                .fault_monitor
                .as_ref()
                .is_some_and(|m| m.check_shadow_stack)
                && emu.shadow_call_stack.len() > 1
            {
                emu.shadow_call_stack.pop();
            }
            let (block, instruction) = match caller.return_to {
                ReturnDestination::Native {
                    block_id,
                    insn_idx,
                    output,
                } => {
                    if let Some(sp) = caller.caller_sp {
                        // Restore the stack pointer before the modeled native call.
                        emu.set_reg("rsp", sp);
                    }
                    if let Some(out) = &output {
                        if emu.architecture == Architecture::Wasm && out.size > 8 {
                            if let Ok(words) = emu.try_read_vec512(&VarNode::reg("r0", out.size)) {
                                let _ = emu.try_write_vec512(out, words);
                            }
                        } else {
                            emu.write_var(out, value);
                        }
                    } else {
                        emu.set_reg(emu.return_register_name(), value);
                    }
                    (block_id, insn_idx)
                }
                ReturnDestination::CppCatch(catch) => {
                    let runtime =
                        windows.expect("catch continuations are only created in Win64 runs");
                    let rip = catch.finish(emu, runtime, max_call_depth, callers, value)?;
                    let old_rsp = emu.get_reg("rsp");
                    let old_rbp = emu.get_reg("rbp");
                    catch.registers.restore(emu);
                    emu.invalidate_flags();
                    let new_rsp = emu.get_reg("rsp");
                    let new_rbp = emu.get_reg("rbp");
                    return resume_windows_frame(
                        emu,
                        runtime,
                        callers,
                        funcs,
                        caller.func_addr,
                        windows_seh::ResumeTarget {
                            rip,
                            new_rsp,
                            rsp_changed: new_rsp != old_rsp,
                            rbp_changed: new_rbp != old_rbp,
                        },
                    );
                }
            };
            Ok((caller.func_addr, block, instruction))
        };
        let deliver_exception = |emu: &mut Self,
                                 runtime: &windows_seh::Runtime<'_>,
                                 raise: windows_seh::RaiseSite,
                                 callers: &mut Vec<CallFrame>,
                                 funcs: &mut BTreeMap<u64, LoadedFunction>,
                                 escaped: Option<&mut Option<windows_seh::Exception>>|
         -> Result<(u64, usize, usize), EmuStopReason> {
            let mut function = raise.function;
            let address = raise.address;
            let exc_code = match raise.kind {
                windows_seh::RaiseKind::Hardware { code, .. } => code,
                _ => 0,
            };
            let pre_regs = emu.record_exception_cfg.then(|| emu.cpu.registers.clone());
            let ev_start = emu.exception_events.len();
            if matches!(
                raise.kind,
                windows_seh::RaiseKind::Software | windows_seh::RaiseKind::RtlRaise
            ) {
                emu.invalidate_flags();
            }
            let target = match windows_seh::dispatch(
                emu,
                runtime,
                raise,
                callers,
                max_call_depth,
                escaped.is_some(),
            )? {
                windows_seh::Dispatch::Escaped(exception) => {
                    let code = exception.code();
                    *escaped.expect("escape mode enabled") = Some(exception);
                    return Err(EmuStopReason::UnhandledWindowsException { code, address });
                }
                windows_seh::Dispatch::Continue(target) => target,
                windows_seh::Dispatch::Catch {
                    function: catcher,
                    landing,
                    depth,
                    code,
                    registers,
                } => {
                    CallFrame::unwind_to(emu, callers, depth);
                    let old_rsp = emu.get_reg("rsp");
                    let old_rbp = emu.get_reg("rbp");
                    registers.restore(emu);
                    emu.invalidate_flags();
                    emu.set_reg("rax", u64::from(code));
                    function = catcher;
                    let new_rsp = emu.get_reg("rsp");
                    let new_rbp = emu.get_reg("rbp");
                    windows_seh::ResumeTarget {
                        rip: landing,
                        new_rsp,
                        rsp_changed: new_rsp != old_rsp,
                        rbp_changed: new_rbp != old_rbp,
                    }
                }
                windows_seh::Dispatch::DirectUnwind {
                    depth,
                    landing,
                    return_value,
                    registers,
                } => {
                    CallFrame::unwind_to(emu, callers, depth);
                    let old_rsp = emu.get_reg("rsp");
                    let old_rbp = emu.get_reg("rbp");
                    registers.restore(emu);
                    emu.invalidate_flags();
                    emu.set_reg("rax", return_value);
                    function = callers
                        .get(depth.saturating_sub(1))
                        .map_or(function, |frame| frame.func_addr);
                    let new_rsp = emu.get_reg("rsp");
                    let new_rbp = emu.get_reg("rbp");
                    windows_seh::ResumeTarget {
                        rip: landing,
                        new_rsp,
                        rsp_changed: new_rsp != old_rsp,
                        rbp_changed: new_rbp != old_rbp,
                    }
                }
                windows_seh::Dispatch::CppCatch(catch) => {
                    let address = catch.handler.address;
                    if catch.depth >= max_call_depth {
                        return Err(EmuStopReason::Halted(format!(
                            "Call-depth limit reached entering C++ catch 0x{address:X}."
                        )));
                    }
                    let sp = emu.windows_funclet_sp()?;
                    cache_function(emu, address, funcs, true).map_err(|error| {
                        EmuStopReason::Halted(format!(
                            "Could not lift C++ catch at 0x{address:X}. {error}"
                        ))
                    })?;
                    CallFrame::unwind_to(emu, callers, catch.depth);
                    emu.enter_windows_funclet(
                        &catch.registers,
                        sp,
                        [0x100, catch.establisher, 0, 0],
                    );
                    callers.push(CallFrame {
                        func_addr: catch.function,
                        windows: Some(catch.registers.clone()),
                        posix_saved: None,
                        caller_sp: None,
                        resume_pc: Some(catch.control_pc),
                        saved_temps: std::mem::take(&mut emu.temps),
                        saved_temp_high_halves: std::mem::take(&mut emu.temp_high_halves),
                        saved_temp_upper_lanes: std::mem::take(&mut emu.temp_upper_lanes),
                        entry_sp: emu.entry_sp,
                        return_to: ReturnDestination::CppCatch(catch),
                        saved_wasm_locals: BTreeMap::new(),
                        saved_wasm_local_high_halves: BTreeMap::new(),
                        irq_saved_cpu: None,
                    });
                    emu.entry_sp = Some(sp);
                    return Ok((address, funcs[&address].code.entry, 0));
                }
            };
            let resume_rip = target.rip;
            let res = resume_windows_frame(emu, runtime, callers, funcs, function, target)?;
            if let Some(pre) = pre_regs.as_ref() {
                let handler_pc = emu
                    .exception_events
                    .get(ev_start..)
                    .and_then(|evs| evs.iter().rev().find_map(|e| e.target))
                    .unwrap_or(0);
                let fault_kind = match exc_code {
                    0xc000_0005 => "win_access_violation",
                    0xc000_001d => "win_illegal_instruction",
                    0x8000_0003 => "win_breakpoint",
                    0xc000_0094 | 0xc000_0095 => "win_divide_fault",
                    0x8000_0001 => "win_guard_page",
                    _ => "win_exception",
                };
                emu.record_exception_transition(
                    address, resume_rip, handler_pc, fault_kind, exc_code, pre,
                );
            }
            Ok(res)
        };
        let jump_posix_pc = |emu: &mut Self,
                             runtime: &posix_runtime::PosixRuntime<'_>,
                             function: u64,
                             funcs: &mut BTreeMap<u64, LoadedFunction>,
                             next_pc: u64|
         -> Result<(u64, usize, usize), EmuStopReason> {
            let epoch = runtime.memory.code_epoch();
            let overridden = runtime.memory.is_overridden(next_pc);
            if let Some((block, index)) = funcs
                .get(&function)
                .filter(|func| func.epoch == epoch || (!overridden && func.epoch == 0))
                .and_then(|func| func.position(next_pc))
            {
                return Ok((function, block, index));
            }
            if !overridden && let Some(target_fn) = runtime.function_at(next_pc) {
                let start = target_fn.start;
                cache_function(emu, start, funcs, false).map_err(EmuStopReason::Halted)?;
                if let Some((block, index)) = funcs[&start].position(next_pc) {
                    return Ok((start, block, index));
                }
            }
            if runtime
                .memory
                .page_is_executable(next_pc, emu.stack_base, emu.heap_cursor)
            {
                if let Some((block, index)) = funcs
                    .get(&next_pc)
                    .filter(|func| func.epoch == epoch)
                    .and_then(|func| func.position(next_pc))
                {
                    return Ok((next_pc, block, index));
                }
                let is_exec = |addr| {
                    runtime
                        .memory
                        .page_is_executable(addr, emu.stack_base, emu.heap_cursor)
                };
                if funcs.get(&function).is_some_and(|func| {
                    func.epoch != epoch
                        && (func.epoch != 0 || runtime.memory.is_overridden(function))
                }) && next_pc >= function
                    && next_pc < function.saturating_add(0x4000)
                    && let Ok(reloaded) = LoadedFunction::load_from_ram(
                        emu,
                        &is_exec,
                        function,
                        track_call_sites,
                        epoch,
                    )
                    && let Some((block, index)) = reloaded.position(next_pc)
                {
                    funcs.insert(function, reloaded);
                    return Ok((function, block, index));
                }
                let loaded =
                    LoadedFunction::load_from_ram(emu, &is_exec, next_pc, track_call_sites, epoch)
                        .map_err(EmuStopReason::Halted)?;
                let (entry, entry_idx) = loaded
                    .position(next_pc)
                    .ok_or(EmuStopReason::UnresolvedBranch(next_pc))?;
                funcs.insert(next_pc, loaded);
                return Ok((next_pc, entry, entry_idx));
            }
            Err(EmuStopReason::UnhandledPosixSignal {
                signal: runtime.os.sig_segv(),
                code: 1,
                address: next_pc,
                fault_address: next_pc,
            })
        };
        let deliver_posix_fault = |emu: &mut Self,
                                   runtime: &posix_runtime::PosixRuntime<'_>,
                                   function: u64,
                                   fault: posix_runtime::PosixFault,
                                   fault_pc: u64,
                                   funcs: &mut BTreeMap<u64, LoadedFunction>|
         -> Result<(u64, usize, usize), EmuStopReason> {
            let pre_regs = emu.record_exception_cfg.then(|| emu.cpu.registers.clone());
            let Some((next_pc, handler_pc)) =
                runtime.dispatch_signal(emu, max_call_depth, fault, fault_pc)?
            else {
                return Err(EmuStopReason::UnhandledPosixSignal {
                    signal: fault.signal,
                    code: fault.code,
                    address: fault_pc,
                    fault_address: fault.fault_address,
                });
            };
            if let Some(pre) = pre_regs.as_ref() {
                let kind = match fault.signal {
                    4 => "posix_sigill",
                    5 => "posix_sigtrap",
                    8 => "posix_sigfpe",
                    7 | 10 => "posix_sigbus",
                    11 => "posix_sigsegv",
                    _ => "posix_signal",
                };
                emu.record_exception_transition(
                    fault_pc,
                    next_pc,
                    handler_pc,
                    kind,
                    u32::try_from(fault.signal).unwrap_or(0),
                    pre,
                );
            }
            jump_posix_pc(emu, runtime, function, funcs, next_pc)
        };
        let deliver_posix_catch = |emu: &mut Self,
                                   runtime: &posix_runtime::PosixRuntime<'_>,
                                   transfer: posix_runtime::CatchTransfer,
                                   callers: &mut Vec<CallFrame>,
                                   funcs: &mut BTreeMap<u64, LoadedFunction>|
         -> Result<(u64, usize, usize), EmuStopReason> {
            CallFrame::unwind_to(emu, callers, transfer.depth);
            if let Some(saved) = transfer.saved_regs {
                saved.restore(emu);
            }
            match runtime.os.arch() {
                Architecture::Arm64 => {
                    emu.set_reg("x0", transfer.header_addr);
                    emu.set_reg("x1", transfer.selector);
                }
                Architecture::X86_64 => {
                    emu.set_reg("rax", transfer.header_addr);
                    emu.set_reg("rdx", transfer.selector);
                }
                _ => {}
            }
            emu.invalidate_flags();
            jump_posix_pc(emu, runtime, transfer.function, funcs, transfer.landing_pad)
        };
        struct InsnCheckpoint {
            address: u64,
            cpu: CpuState,
            register_high_halves: BTreeMap<String, u64>,
            register_upper_lanes: BTreeMap<String, [u64; 6]>,
            x86_trap_flag: bool,
            x86_resume_flag: bool,
            x86_direction_flag: bool,
            pending_dr6_hits: u64,
        }
        let fault_info = |reason: &EmuStopReason| -> Option<(u32, u64, Vec<u64>)> {
            match *reason {
                EmuStopReason::X86DivideFault {
                    address,
                    zero_divisor: true,
                } => Some((0xc000_0094, address, Vec::new())),
                EmuStopReason::X86DivideFault { address, .. } => {
                    Some((0xc000_0095, address, Vec::new()))
                }
                EmuStopReason::X86InvalidOpcode { address } => {
                    Some((0xc000_001d, address, Vec::new()))
                }
                EmuStopReason::X86Breakpoint { address } => Some((0x8000_0003, address, vec![0])),
                EmuStopReason::X86AccessViolation {
                    address,
                    fault_address,
                    operation,
                } => Some((0xc000_0005, address, vec![operation, fault_address])),
                EmuStopReason::X86GuardPage {
                    address,
                    fault_address,
                    operation,
                } => Some((0x8000_0001, address, vec![operation, fault_address])),
                _ => None,
            }
        };
        let mut last_insn_addr: Option<u64> = None;
        let mut trap_armed = false;
        let mut checkpoint: Option<InsnCheckpoint> = None;
        let mut call_stack: Vec<CallFrame> = Vec::new();
        let mut cur_func_addr = entry_addr;
        let mut block_id = funcs[&entry_addr].code.entry;
        let mut insn_idx = 0usize;
        let mut last_cov_block_pc: u64 = 0;

        let stop = 'dispatch_loop: loop {
            let reason = loop {
                let watchdog_limit = self
                    .fault_monitor
                    .as_ref()
                    .and_then(|m| m.watchdog_steps)
                    .map_or(self.max_steps, |w| self.max_steps.min(w));
                if self.step_count >= watchdog_limit {
                    if let Some(mon) = &self.fault_monitor
                        && mon.watchdog_steps.is_some_and(|w| self.step_count >= w)
                    {
                        self.recorded_faults.push(crate::mmio_model::FaultEvent {
                            kind: crate::mmio_model::FaultKind::WatchdogTimeout,
                            pc: self.cpu.pc,
                            fault_addr: None,
                            step: self.step_count,
                            detail: format!("Watchdog step budget ({watchdog_limit}) exhausted"),
                        });
                    }
                    break EmuStopReason::StepLimitReached;
                }
                let cur_func = &funcs[&cur_func_addr];
                let Some(block) = cur_func.code.blocks.get(block_id) else {
                    break EmuStopReason::Halted(format!("Invalid block id {block_id}"));
                };
                if insn_idx >= block.insns.len() {
                    if self.track_edge_coverage && block.insns.is_empty() {
                        let bpc = block.start_address;
                        self.covered_blocks.insert(bpc);
                        let edge = (last_cov_block_pc >> 1) ^ bpc;
                        self.edge_coverage_hashes.insert(edge);
                        last_cov_block_pc = bpc;
                    }
                    if let Some(&next) = block.successors.first() {
                        block_id = next;
                        insn_idx = 0;
                        continue;
                    }
                    let ret = self.get_reg(self.return_register_name());
                    if let Some(frame) = call_stack.pop() {
                        match resume(self, frame, &mut call_stack, &mut funcs, ret) {
                            Ok(next) => {
                                last_insn_addr = None;
                                (cur_func_addr, block_id, insn_idx) = next;
                            }
                            Err(reason) => break reason,
                        };
                        continue;
                    }
                    break EmuStopReason::Returned(ret);
                }

                let block_start_address = block.start_address;
                let insn = block.insns[insn_idx].clone();
                if self.step_count > 0 && self.breakpoints.contains(&insn.address) {
                    self.cpu.pc = insn.address;
                    break EmuStopReason::BreakpointHit(insn.address);
                }
                if (windows.is_some() || posix.is_some() || self.track_wx_unpack)
                    && last_insn_addr != Some(insn.address)
                {
                    if let Some(runtime) = windows {
                        let exec_hits = if !self.x86_resume_flag {
                            self.match_hw_exec_bp(insn.address)
                        } else {
                            0
                        };
                        if trap_armed || self.pending_dr6_hits != 0 || exec_hits != 0 {
                            let tf_bit = if trap_armed { 0x4000 } else { 0 };
                            self.x86_dr6 = (self.x86_dr6 & !0x400f)
                                | self.pending_dr6_hits
                                | exec_hits
                                | tf_bit;
                            trap_armed = false;
                            self.x86_trap_flag = false;
                            self.pending_dr6_hits = 0;
                            self.x86_resume_flag = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            self.cpu.pc = insn.address;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address: insn.address,
                                control_pc: insn.address,
                                kind: windows_seh::RaiseKind::Hardware {
                                    code: 0x8000_0004,
                                    arguments: Vec::new(),
                                },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                    } else if let Some(runtime) = posix
                        && (trap_armed || self.pending_dr6_hits != 0)
                    {
                        self.x86_dr6 = (self.x86_dr6 & !0x400f)
                            | self.pending_dr6_hits
                            | if trap_armed { 0x4000 } else { 0 };
                        trap_armed = false;
                        self.x86_trap_flag = false;
                        self.pending_dr6_hits = 0;
                        self.x86_resume_flag = false;
                        last_insn_addr = None;
                        checkpoint = None;
                        self.cpu.pc = insn.address;
                        let fault = posix_runtime::PosixFault {
                            signal: runtime.os.sig_trap(),
                            code: 2, // TRAP_TRACE
                            fault_address: insn.address,
                        };
                        match deliver_posix_fault(
                            self,
                            runtime,
                            cur_func_addr,
                            fault,
                            insn.address,
                            &mut funcs,
                        ) {
                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                            Err(reason) => break reason,
                        }
                        continue;
                    }
                    self.cpu.pc = insn.address;
                    if self.track_wx_unpack {
                        self.maybe_record_wx(
                            self.wx_last_pc.unwrap_or(cur_func_addr),
                            insn.address,
                        );
                        self.wx_last_pc = Some(insn.address);
                    }
                    if !(self.track_wx_unpack && self.ram_overlay.is_written(insn.address))
                        && let Err(stop) =
                            self.check_win_access(insn.address, 1, windows_seh::WinAccess::Execute)
                    {
                        if let Some(runtime) = windows {
                            let Some((code, address, arguments)) = fault_info(&stop) else {
                                break stop;
                            };
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            self.cpu.pc = address;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address,
                                control_pc: address,
                                kind: windows_seh::RaiseKind::Hardware { code, arguments },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        } else if let Some(runtime) = posix {
                            let fault = match stop {
                                EmuStopReason::UnhandledPosixSignal {
                                    signal,
                                    code,
                                    fault_address,
                                    ..
                                } => posix_runtime::PosixFault {
                                    signal,
                                    code,
                                    fault_address,
                                },
                                other => break other,
                            };
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            match deliver_posix_fault(
                                self,
                                runtime,
                                cur_func_addr,
                                fault,
                                insn.address,
                                &mut funcs,
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                    }
                    let dirty_epoch = windows
                        .filter(|rt| {
                            rt.memory.code_epoch() != cur_func.epoch
                                && rt.memory.is_code_dirty(insn.address)
                                && rt.memory.page_is_executable(
                                    insn.address,
                                    self.stack_base,
                                    self.heap_cursor,
                                )
                        })
                        .map(|rt| rt.memory.code_epoch())
                        .or_else(|| {
                            posix
                                .filter(|rt| {
                                    rt.memory.code_epoch() != cur_func.epoch
                                        && rt.memory.is_code_dirty(insn.address)
                                        && rt.memory.page_is_executable(
                                            insn.address,
                                            self.stack_base,
                                            self.heap_cursor,
                                        )
                                })
                                .map(|rt| rt.memory.code_epoch())
                        })
                        .or_else(|| {
                            (self.track_wx_unpack
                                && windows.is_none()
                                && posix.is_none()
                                && self.code_epoch != cur_func.epoch
                                && self.ram_overlay.is_written(insn.address))
                            .then_some(self.code_epoch)
                        });
                    if let Some(epoch) = dirty_epoch {
                        let is_exec = |addr: u64| {
                            (self.track_wx_unpack && self.ram_overlay.is_written(addr))
                                || windows.is_some_and(|r| {
                                    r.memory.page_is_executable(
                                        addr,
                                        self.stack_base,
                                        self.heap_cursor,
                                    )
                                })
                                || posix.is_some_and(|r| {
                                    r.memory.page_is_executable(
                                        addr,
                                        self.stack_base,
                                        self.heap_cursor,
                                    )
                                })
                        };
                        match LoadedFunction::load_from_ram(
                            self,
                            &is_exec,
                            insn.address,
                            track_call_sites,
                            epoch,
                        ) {
                            Ok(loaded) => {
                                let Some((entry, entry_idx)) = loaded.position(insn.address) else {
                                    break EmuStopReason::UnresolvedBranch(insn.address);
                                };
                                funcs.insert(insn.address, loaded);
                                cur_func_addr = insn.address;
                                block_id = entry;
                                insn_idx = entry_idx;
                                last_insn_addr = None;
                                checkpoint = None;
                                continue;
                            }
                            Err(err) => break EmuStopReason::Halted(err),
                        }
                    }
                    let need_checkpoint = posix.is_some()
                        || windows.is_some_and(|rt| {
                            rt.has_active_exception_handlers() || self.x86_trap_flag
                        });
                    checkpoint = need_checkpoint.then(|| InsnCheckpoint {
                        address: insn.address,
                        cpu: self.cpu.clone(),
                        register_high_halves: self.register_high_halves.clone(),
                        register_upper_lanes: self.register_upper_lanes.clone(),
                        x86_trap_flag: self.x86_trap_flag,
                        x86_resume_flag: self.x86_resume_flag,
                        x86_direction_flag: self.x86_direction_flag,
                        pending_dr6_hits: self.pending_dr6_hits,
                    });
                    if windows.is_some() || posix.is_some() {
                        self.x86_resume_flag = false;
                        if self.x86_trap_flag {
                            trap_armed = true;
                        }
                    }
                    last_insn_addr = Some(insn.address);
                }

                if self.track_edge_coverage && insn_idx == 0 {
                    self.covered_blocks.insert(block_start_address);
                    let edge = (last_cov_block_pc >> 1) ^ block_start_address;
                    self.edge_coverage_hashes.insert(edge);
                    last_cov_block_pc = block_start_address;
                }

                if matches!(insn.op, Op::Call | Op::CallInd) {
                    self.cpu.pc = insn.address;
                    self.step_count += 1;
                    if !self.track_wx_unpack && self.trace.len() < 50_000 {
                        self.trace.push(TraceStep {
                            step: self.step_count,
                            address: insn.address,
                        });
                    }
                    let target = match insn.inputs.first() {
                        Some(v) => match self.try_read_var(v) {
                            Ok(val) => val,
                            Err(reason) => {
                                if let Some(runtime) = windows {
                                    let Some((code, fault_insn, arguments)) = fault_info(&reason)
                                    else {
                                        break reason;
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == fault_insn
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                        self.x86_trap_flag = cp.x86_trap_flag;
                                        self.x86_resume_flag = cp.x86_resume_flag;
                                        self.x86_direction_flag = cp.x86_direction_flag;
                                        self.pending_dr6_hits = cp.pending_dr6_hits;
                                    }
                                    self.cpu.pc = fault_insn;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: fault_insn,
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                } else if let Some(runtime) = posix {
                                    let (fault, fault_pc) = match reason {
                                        EmuStopReason::UnhandledPosixSignal {
                                            signal,
                                            code,
                                            fault_address,
                                            ..
                                        } => (
                                            posix_runtime::PosixFault {
                                                signal,
                                                code,
                                                fault_address,
                                            },
                                            insn.address,
                                        ),
                                        _ => match runtime.fault_to_signal(&reason) {
                                            Some(pair) => pair,
                                            None => break reason,
                                        },
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == insn.address
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                    }
                                    self.cpu.pc = fault_pc;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        fault_pc,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                break reason;
                            }
                        },
                        None => 0,
                    };
                    if matches!(insn.op, Op::CallInd) {
                        self.indirect_observations.push((insn.address, target));
                    }
                    let resolved_target =
                        windows.map_or(target, |runtime| runtime.import_target(self, target));
                    let resolved_target = self
                        .stub_redirects
                        .get(&resolved_target)
                        .copied()
                        .or_else(|| self.stub_redirects.get(&target).copied())
                        .unwrap_or(resolved_target);
                    if let Some(stub) = self
                        .call_stubs
                        .get(&target)
                        .or_else(|| self.call_stubs.get(&resolved_target))
                        .cloned()
                    {
                        let ret_val = stub(self);
                        if let Some(chk) = self.chk_fail.take() {
                            break EmuStopReason::CheckFailed {
                                function: chk.function,
                                address: chk.address,
                            };
                        }
                        if let Some(out) = &insn.output {
                            self.write_var(out, ret_val);
                        } else {
                            let ret_reg = self.return_register_name();
                            self.set_reg(ret_reg, ret_val);
                        }
                        last_insn_addr = None;
                        insn_idx += 1;
                        continue;
                    }
                    let mut target = resolved_target;
                    if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
                        target &= !1;
                    }
                    if self.architecture == Architecture::Wasm
                        && let Some(wasm) = self.wasm_module.clone()
                    {
                        if insn.op == Op::CallInd
                            && let Some(rest) = insn.note.as_deref().and_then(|n| {
                                n.strip_prefix("wasm_call_indirect:")
                                    .or_else(|| n.strip_prefix("wasm_return_call_indirect:"))
                            })
                        {
                            let mut parts = rest.split(':');
                            let tbl_idx = parts
                                .next()
                                .and_then(|s| s.parse::<usize>().ok())
                                .unwrap_or(0);
                            let type_idx = parts
                                .next()
                                .and_then(|s| s.parse::<u32>().ok())
                                .unwrap_or(0);
                            let slot = target as u32 as usize;
                            let Some(table) = wasm.tables.get(tbl_idx) else {
                                break EmuStopReason::Halted("wasm trap: undefined table".into());
                            };
                            let Some(entry) = table.entries.get(slot) else {
                                break EmuStopReason::Halted("wasm trap: undefined element".into());
                            };
                            let Some(fidx) = *entry else {
                                break EmuStopReason::Halted(
                                    "wasm trap: uninitialized element".into(),
                                );
                            };
                            if wasm.func_type_idx(fidx) != Some(type_idx) {
                                break EmuStopReason::Halted(
                                    "wasm trap: indirect call type mismatch".into(),
                                );
                            }
                            let Some(va) = wasm.func_va(fidx) else {
                                break EmuStopReason::Halted("wasm trap: undefined element".into());
                            };
                            self.indirect_observations.push((insn.address, va));
                            target = va;
                        }
                        if let Some(imp) = wasm.import_by_va(target) {
                            match self.exec_wasi_import(&imp.module, &imp.name) {
                                Ok(ret_val) => {
                                    if let Some(out) = &insn.output {
                                        self.write_var(out, ret_val);
                                    } else {
                                        self.set_reg("r0", ret_val);
                                    }
                                    last_insn_addr = None;
                                    insn_idx += 1;
                                    continue;
                                }
                                Err(stop) => break stop,
                            }
                        }
                    }
                    let resume_pc = cur_func.return_pcs.get(&insn.address).copied();
                    let effective_win_import = windows
                        .and_then(|rt| rt.import(target))
                        .or_else(|| self.synthetic_win_models.get(&target).copied())
                        .or_else(|| {
                            if let Some((lib, sym)) =
                                self.synthetic_win_exports.get(&target).cloned()
                            {
                                if self.track_wx_unpack {
                                    self.recorded_unpack_imports.push(
                                        zeus_formats::rebuild::RecoveredImport {
                                            slot_va: self.cpu.pc,
                                            thunk_va: Some(target),
                                            library: lib,
                                            symbol: sym,
                                            resolved_va: target,
                                        },
                                    );
                                }
                                Some(windows_seh::Import::External)
                            } else {
                                None
                            }
                        });
                    if let Some(import) = effective_win_import {
                        let root_base = windows
                            .and_then(|rt| rt.root.layout.image_base)
                            .unwrap_or(0x1_4000_0000);
                        if let Some(ret_val) = self.eval_synthetic_loader_api(import, root_base) {
                            self.invalidate_flags();
                            if let Some(out) = &insn.output {
                                self.write_var(out, ret_val);
                            } else {
                                self.set_reg("rax", ret_val);
                            }
                            last_insn_addr = None;
                            insn_idx += 1;
                            continue;
                        }
                    }
                    if let Some(runtime) = windows
                        && let Some(import) = effective_win_import
                    {
                        let write_ret = |emu: &mut Self, value| {
                            if let Some(out) = &insn.output {
                                emu.write_var(out, value);
                            } else {
                                emu.set_reg("rax", value);
                            }
                        };
                        match import {
                            windows_seh::Import::ExitProcess => {
                                break EmuStopReason::Exited(self.get_reg("rcx") as u32);
                            }
                            windows_seh::Import::Unmodeled => {
                                break runtime.unmodeled_import(target);
                            }
                            windows_seh::Import::External
                            | windows_seh::Import::LoadLibraryA
                            | windows_seh::Import::LoadLibraryW
                            | windows_seh::Import::GetModuleHandleA
                            | windows_seh::Import::GetModuleHandleW
                            | windows_seh::Import::GetProcAddress
                            | windows_seh::Import::IsDebuggerPresent
                            | windows_seh::Import::CheckRemoteDebuggerPresent
                            | windows_seh::Import::NtQueryInformationProcess
                            | windows_seh::Import::NtSetInformationThread
                            | windows_seh::Import::OutputDebugString => {
                                let val = self
                                    .eval_synthetic_loader_api(
                                        import,
                                        runtime.root.layout.image_base.unwrap_or(0x1_4000_0000),
                                    )
                                    .unwrap_or(0);
                                self.invalidate_flags();
                                write_ret(self, val);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            other_api @ (windows_seh::Import::TlsAlloc
                            | windows_seh::Import::TlsGetValue
                            | windows_seh::Import::TlsSetValue
                            | windows_seh::Import::TlsFree
                            | windows_seh::Import::GetProcessHeap
                            | windows_seh::Import::HeapAlloc
                            | windows_seh::Import::HeapFree
                            | windows_seh::Import::HeapReAlloc
                            | windows_seh::Import::GetLastError
                            | windows_seh::Import::SetLastError
                            | windows_seh::Import::GetCurrentProcess
                            | windows_seh::Import::GetCurrentProcessId
                            | windows_seh::Import::GetCurrentThreadId
                            | windows_seh::Import::GetTickCount
                            | windows_seh::Import::GetTickCount64
                            | windows_seh::Import::QueryPerformanceCounter
                            | windows_seh::Import::GetSystemTimeAsFileTime
                            | windows_seh::Import::IsProcessorFeaturePresent
                            | windows_seh::Import::InitializeCriticalSection
                            | windows_seh::Import::EnterCriticalSection
                            | windows_seh::Import::LeaveCriticalSection
                            | windows_seh::Import::DeleteCriticalSection
                            | windows_seh::Import::EncodePointer
                            | windows_seh::Import::DecodePointer
                            | windows_seh::Import::CrtMalloc
                            | windows_seh::Import::CrtCalloc
                            | windows_seh::Import::CrtFree
                            | windows_seh::Import::CrtMemcpy
                            | windows_seh::Import::CrtMemset
                            | windows_seh::Import::CrtStrlen) => {
                                let val = self
                                    .eval_synthetic_loader_api(
                                        other_api,
                                        runtime.root.layout.image_base.unwrap_or(0x1_4000_0000),
                                    )
                                    .unwrap_or(0);
                                self.invalidate_flags();
                                write_ret(self, val);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::SetErrorMode => {
                                let prev = runtime.set_error_mode(self.get_reg("rcx") as u32);
                                self.invalidate_flags();
                                write_ret(self, u64::from(prev));
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::AddVectoredExceptionHandler => {
                                let handle = runtime.add_vectored(
                                    false,
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                );
                                self.invalidate_flags();
                                write_ret(self, handle);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RemoveVectoredExceptionHandler => {
                                let removed = runtime.remove_vectored(false, self.get_reg("rcx"));
                                self.invalidate_flags();
                                write_ret(self, removed);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::AddVectoredContinueHandler => {
                                let handle = runtime.add_vectored(
                                    true,
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                );
                                self.invalidate_flags();
                                write_ret(self, handle);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RemoveVectoredContinueHandler => {
                                let removed = runtime.remove_vectored(true, self.get_reg("rcx"));
                                self.invalidate_flags();
                                write_ret(self, removed);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::SetUnhandledExceptionFilter => {
                                let prev =
                                    runtime.set_unhandled_exception_filter(self.get_reg("rcx"));
                                self.invalidate_flags();
                                write_ret(self, prev);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::VirtualAlloc => {
                                let addr = runtime
                                    .memory
                                    .virtual_alloc(
                                        self.get_reg("rcx"),
                                        self.get_reg("rdx"),
                                        self.get_reg("r8") as u32,
                                        self.get_reg("r9") as u32,
                                    )
                                    .unwrap_or(0);
                                self.invalidate_flags();
                                write_ret(self, addr);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::VirtualProtect => {
                                let old_ptr = self.get_reg("r9");
                                if let Err(stop) =
                                    self.check_win_access(old_ptr, 4, windows_seh::WinAccess::Write)
                                {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: resume_pc.unwrap_or(fault_insn),
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let ok = if let Some(prev) = runtime.memory.virtual_protect(
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                    self.get_reg("r8") as u32,
                                    self.stack_base,
                                    self.heap_cursor,
                                ) {
                                    self.write_memory(old_ptr, &prev.to_le_bytes());
                                    1
                                } else {
                                    0
                                };
                                self.invalidate_flags();
                                write_ret(self, ok);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::VirtualFree => {
                                let ok = u64::from(runtime.memory.virtual_free(
                                    self.get_reg("rcx"),
                                    self.get_reg("rdx"),
                                    self.get_reg("r8") as u32,
                                ));
                                self.invalidate_flags();
                                write_ret(self, ok);
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RtlCaptureContext => {
                                let ctx_ptr = self.get_reg("rcx");
                                if let Err(stop) = self.check_win_access(
                                    ctx_ptr,
                                    0x4d0,
                                    windows_seh::WinAccess::Write,
                                ) {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: resume_pc.unwrap_or(fault_insn),
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let ctx = windows_seh::capture_context(
                                    self,
                                    resume_pc.unwrap_or(insn.address),
                                );
                                self.write_memory(ctx_ptr, &ctx);
                                self.invalidate_flags();
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RtlRestoreContext
                            | windows_seh::Import::NtContinue => {
                                let ctx_ptr = self.get_reg("rcx");
                                if let Err(stop) = self.check_win_access(
                                    ctx_ptr,
                                    0x4d0,
                                    windows_seh::WinAccess::Read,
                                ) {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: resume_pc.unwrap_or(fault_insn),
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let raw = self.read_memory(ctx_ptr, 0x4d0);
                                let bytes: [u8; 0x4d0] = raw.try_into().expect("0x4d0 bytes");
                                let target = match windows_seh::restore_context(self, &bytes) {
                                    Ok(target) => target,
                                    Err(reason) => break reason,
                                };
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                match resume_windows_frame(
                                    self,
                                    runtime,
                                    &mut call_stack,
                                    &mut funcs,
                                    cur_func_addr,
                                    target,
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            windows_seh::Import::RtlUnwindEx => {
                                let target_frame = self.get_reg("rcx");
                                let target_ip = self.get_reg("rdx");
                                let record_ptr = self.get_reg("r8");
                                let return_value = self.get_reg("r9");
                                let orig_ctx_ptr =
                                    self.read_int(self.get_reg("rsp").wrapping_add(0x20), 8);
                                if orig_ctx_ptr != 0
                                    && self
                                        .check_win_access(
                                            orig_ctx_ptr,
                                            0x4d0,
                                            windows_seh::WinAccess::Write,
                                        )
                                        .is_ok()
                                {
                                    let ctx = windows_seh::capture_context(
                                        self,
                                        resume_pc.unwrap_or(insn.address),
                                    );
                                    self.write_memory(orig_ctx_ptr, &ctx);
                                }
                                let req = windows_seh::UnwindRequest {
                                    target_frame,
                                    target_ip,
                                    record_ptr,
                                    return_value,
                                };
                                if funclet {
                                    runtime.request_unwind(req);
                                    self.set_reg("rax", 0);
                                    break EmuStopReason::Returned(0);
                                }
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let dispatch = match windows_seh::unwind_direct(
                                    self,
                                    runtime,
                                    req,
                                    &call_stack,
                                    max_call_depth,
                                ) {
                                    Ok(dispatch) => dispatch,
                                    Err(reason) => break reason,
                                };
                                let windows_seh::Dispatch::DirectUnwind {
                                    depth,
                                    landing,
                                    return_value,
                                    registers,
                                } = dispatch
                                else {
                                    unreachable!("unwind_direct only returns DirectUnwind");
                                };
                                CallFrame::unwind_to(self, &mut call_stack, depth);
                                let old_rsp = self.get_reg("rsp");
                                let old_rbp = self.get_reg("rbp");
                                registers.restore(self);
                                self.invalidate_flags();
                                self.set_reg("rax", return_value);
                                let frame_func = call_stack
                                    .get(depth.saturating_sub(1))
                                    .map_or(cur_func_addr, |frame| frame.func_addr);
                                let new_rsp = self.get_reg("rsp");
                                let new_rbp = self.get_reg("rbp");
                                match resume_windows_frame(
                                    self,
                                    runtime,
                                    &mut call_stack,
                                    &mut funcs,
                                    frame_func,
                                    windows_seh::ResumeTarget {
                                        rip: landing,
                                        new_rsp,
                                        rsp_changed: new_rsp != old_rsp,
                                        rbp_changed: new_rbp != old_rbp,
                                    },
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            windows_seh::Import::ExceptionPtr(op) => {
                                match runtime.exception_ptrs.apply(
                                    op,
                                    self,
                                    runtime,
                                    &call_stack,
                                    max_call_depth,
                                ) {
                                    Ok(Some(value)) => write_ret(self, value),
                                    Ok(None) => {}
                                    Err(reason) => break reason,
                                }
                                self.invalidate_flags();
                                last_insn_addr = None;
                                insn_idx += 1;
                                continue;
                            }
                            windows_seh::Import::RtlRaiseException => {
                                let rec_ptr = self.get_reg("rcx");
                                let fault = self
                                    .check_win_access(rec_ptr, 32, windows_seh::WinAccess::Read)
                                    .and_then(|()| {
                                        let count = usize::try_from(
                                            self.read_int(rec_ptr.wrapping_add(24), 4),
                                        )
                                        .unwrap_or(16)
                                        .min(15);
                                        self.check_win_access(
                                            rec_ptr,
                                            32 + count * 8,
                                            windows_seh::WinAccess::Read,
                                        )
                                    });
                                if let Err(EmuStopReason::X86AccessViolation {
                                    fault_address,
                                    operation,
                                    ..
                                }) = fault
                                {
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: insn.address,
                                        control_pc: resume_pc.unwrap_or(insn.address),
                                        kind: windows_seh::RaiseKind::Hardware {
                                            code: 0xc000_0005,
                                            arguments: vec![operation, fault_address],
                                        },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                let Some(control_pc) = resume_pc else {
                                    break EmuStopReason::Halted(
                                        "Missing Windows call continuation.".into(),
                                    );
                                };
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let raise = windows_seh::RaiseSite {
                                    function: cur_func_addr,
                                    address: insn.address,
                                    control_pc,
                                    kind: windows_seh::RaiseKind::RtlRaise,
                                };
                                match deliver_exception(
                                    self,
                                    runtime,
                                    raise,
                                    &mut call_stack,
                                    &mut funcs,
                                    escaped.as_deref_mut(),
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            windows_seh::Import::RaiseException
                            | windows_seh::Import::RtlRaiseStatus
                            | windows_seh::Import::CxxThrowException
                            | windows_seh::Import::RethrowExceptionPtr => {
                                let Some(control_pc) = resume_pc else {
                                    break EmuStopReason::Halted(
                                        "Missing Windows call continuation.".into(),
                                    );
                                };
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let raise = windows_seh::RaiseSite {
                                    function: cur_func_addr,
                                    address: insn.address,
                                    control_pc,
                                    kind: match import {
                                        windows_seh::Import::RaiseException => {
                                            windows_seh::RaiseKind::Software
                                        }
                                        windows_seh::Import::RtlRaiseStatus => {
                                            windows_seh::RaiseKind::RtlStatus
                                        }
                                        windows_seh::Import::CxxThrowException => {
                                            windows_seh::RaiseKind::Cpp
                                        }
                                        _ => windows_seh::RaiseKind::Saved,
                                    },
                                };
                                match deliver_exception(
                                    self,
                                    runtime,
                                    raise,
                                    &mut call_stack,
                                    &mut funcs,
                                    escaped.as_deref_mut(),
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                        }
                    }
                    if let Some(runtime) = posix
                        && let Some(imp) = runtime.import(target)
                    {
                        let step = match runtime.run_import(
                            self,
                            imp,
                            insn.address,
                            cur_func_addr,
                            &call_stack,
                            max_call_depth,
                        ) {
                            Ok(step) => step,
                            Err(reason) => break reason,
                        };
                        last_insn_addr = None;
                        checkpoint = None;
                        match step {
                            posix_runtime::ImportOutcome::Exit(code) => {
                                break EmuStopReason::Exited(code);
                            }
                            posix_runtime::ImportOutcome::Return(value) => {
                                self.invalidate_flags();
                                if let Some(out) = &insn.output {
                                    self.write_var(out, value);
                                } else {
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, value);
                                }
                                insn_idx += 1;
                            }
                            posix_runtime::ImportOutcome::Transfer(transfer) => {
                                match deliver_posix_catch(
                                    self,
                                    runtime,
                                    transfer,
                                    &mut call_stack,
                                    &mut funcs,
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                            }
                            posix_runtime::ImportOutcome::RaiseFault(fault) => {
                                self.invalidate_flags();
                                if let Some(out) = &insn.output {
                                    self.write_var(out, 0);
                                } else {
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                }
                                let next_addr =
                                    resume_pc.unwrap_or_else(|| insn.address.wrapping_add(4));
                                match deliver_posix_fault(
                                    self,
                                    runtime,
                                    cur_func_addr,
                                    fault,
                                    next_addr,
                                    &mut funcs,
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                            }
                            posix_runtime::ImportOutcome::SetJmp { env } => {
                                if let Err(stop) =
                                    self.check_win_access(env, 8, windows_seh::WinAccess::Write)
                                {
                                    let EmuStopReason::UnhandledPosixSignal {
                                        signal,
                                        code,
                                        fault_address,
                                        ..
                                    } = stop
                                    else {
                                        break stop;
                                    };
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        posix_runtime::PosixFault {
                                            signal,
                                            code,
                                            fault_address,
                                        },
                                        insn.address,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                self.write_memory(env, &1u64.to_le_bytes());
                                let saved_regs = posix_runtime::SavedRegs::read(self);
                                runtime.jmp_bufs.borrow_mut().insert(
                                    env,
                                    posix_runtime::JmpBufEntry {
                                        invocation_id: posix_invocation_id,
                                        func_addr: cur_func_addr,
                                        call_depth: call_stack.len(),
                                        block_id,
                                        insn_idx: insn_idx + 1,
                                        output: insn.output.clone(),
                                        caller_sp: None,
                                        entry_sp: self.entry_sp,
                                        saved_regs,
                                        saved_temps: self.temps.clone(),
                                        saved_temp_high_halves: self.temp_high_halves.clone(),
                                        saved_temp_upper_lanes: self.temp_upper_lanes.clone(),
                                    },
                                );
                                self.invalidate_flags();
                                if let Some(out) = &insn.output {
                                    self.write_var(out, 0);
                                } else {
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                }
                                insn_idx += 1;
                            }
                            posix_runtime::ImportOutcome::LongJmp { env, value } => {
                                break EmuStopReason::PosixLongJmp { env, value };
                            }
                        }
                        continue;
                    }
                    if self.architecture == Architecture::PowerPc64
                        && detached_entry(self, target).is_none()
                        && analysis_at(target)
                            .and_then(|image| image.layout.section(target))
                            .is_some_and(|sec| sec.name == ".opd" && !sec.executable)
                    {
                        let opd_entry = self.read_int(target, 8);
                        let opd_toc = self.read_int(target.wrapping_add(8), 8);
                        if opd_entry != 0 && detached_entry(self, opd_entry).is_some() {
                            target = opd_entry;
                            if opd_toc != 0 {
                                self.set_reg("r2", opd_toc);
                            }
                        }
                    }
                    if let Some(detached) = detached_entry(self, target) {
                        if call_stack.len() >= max_call_depth {
                            break EmuStopReason::Halted(format!(
                                "Call-depth limit reached entering 0x{target:X}."
                            ));
                        }
                        let posix_saved = posix.and_then(|_| posix_runtime::SavedRegs::read(self));
                        cache_function(self, target, &mut funcs, detached).map_err(|error| {
                            format!("Could not lift callee at 0x{target:X}. {error}")
                        })?;
                        let before = windows.map(|_| windows_seh::Registers::read(self));
                        let caller_sp = has_x64_return_slot.then(|| self.get_reg("rsp"));
                        if let Some(caller_sp) = caller_sp {
                            let Some(pc) = resume_pc else {
                                break EmuStopReason::Halted(
                                    "Missing x86-64 call continuation.".into(),
                                );
                            };
                            let Some(sp) = caller_sp.checked_sub(8) else {
                                break EmuStopReason::Halted(
                                    "x86-64 return slot is outside guest memory.".into(),
                                );
                            };
                            if let Err(stop) =
                                self.check_win_access(sp, 8, windows_seh::WinAccess::Write)
                            {
                                if let Some(runtime) = windows {
                                    let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: fault_insn,
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                } else if let Some(runtime) = posix {
                                    let EmuStopReason::UnhandledPosixSignal {
                                        signal,
                                        code,
                                        fault_address,
                                        ..
                                    } = stop
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        posix_runtime::PosixFault {
                                            signal,
                                            code,
                                            fault_address,
                                        },
                                        insn.address,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                break stop;
                            }
                            self.set_reg("rsp", sp);
                            self.seed_memory(sp, &pc.to_le_bytes());
                        }
                        if self.architecture == Architecture::Wasm
                            && insn
                                .note
                                .as_deref()
                                .is_some_and(|n| n.starts_with("wasm_return_call"))
                        {
                            self.temps.clear();
                            self.temp_high_halves.clear();
                            self.temp_upper_lanes.clear();
                            let _ = self.take_wasm_locals();
                            cur_func_addr = target;
                            block_id = funcs[&target].code.entry;
                            insn_idx = 0;
                            last_insn_addr = None;
                            continue;
                        }
                        let (saved_wasm_locals, saved_wasm_local_high_halves) =
                            self.take_wasm_locals();
                        call_stack.push(CallFrame {
                            func_addr: cur_func_addr,
                            return_to: ReturnDestination::Native {
                                block_id,
                                insn_idx: insn_idx + 1,
                                output: insn.output.clone(),
                            },
                            saved_temps: std::mem::take(&mut self.temps),
                            saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                            saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                            entry_sp: self.entry_sp,
                            resume_pc,
                            caller_sp,
                            windows: before,
                            posix_saved,
                            saved_wasm_locals,
                            saved_wasm_local_high_halves,
                            irq_saved_cpu: None,
                        });
                        if let Some(mon) = &self.fault_monitor
                            && mon.check_shadow_stack
                        {
                            self.shadow_call_stack.push(ShadowCallFrame {
                                expected_ret_pc: resume_pc.unwrap_or(0),
                                saved_lr_slots: BTreeSet::new(),
                            });
                        }
                        self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                        cur_func_addr = target;
                        block_id = funcs[&target].code.entry;
                        insn_idx = 0;
                        last_insn_addr = None;
                        continue;
                    }
                    if let Some(runtime) = posix
                        && (target == 0
                            || !runtime.memory.page_is_executable(
                                target,
                                self.stack_base,
                                self.heap_cursor,
                            ))
                    {
                        if runtime.is_external_symbol(target) {
                            self.invalidate_flags();
                            if let Some(out) = &insn.output {
                                self.write_var(out, 0);
                            } else {
                                let ret_reg = self.return_register_name();
                                self.set_reg(ret_reg, 0);
                            }
                            insn_idx += 1;
                            continue;
                        }
                        if let Err(fault) = runtime.memory.check_access(
                            target,
                            1,
                            posix_runtime::PosixAccess::Execute,
                            self.stack_base,
                            self.heap_cursor,
                        ) {
                            if call_stack.len() >= max_call_depth {
                                break EmuStopReason::Halted(format!(
                                    "Call-depth limit reached entering 0x{target:X}."
                                ));
                            }
                            let posix_saved = posix_runtime::SavedRegs::read(self);
                            let caller_sp = has_x64_return_slot.then(|| self.get_reg("rsp"));
                            if let Some(caller_sp) = caller_sp {
                                let Some(pc) = resume_pc else {
                                    break EmuStopReason::Halted(
                                        "Missing x86-64 call continuation.".into(),
                                    );
                                };
                                let Some(sp) = caller_sp.checked_sub(8) else {
                                    break EmuStopReason::Halted(
                                        "x86-64 return slot is outside guest memory.".into(),
                                    );
                                };
                                if let Err(stop) =
                                    self.check_win_access(sp, 8, windows_seh::WinAccess::Write)
                                {
                                    let EmuStopReason::UnhandledPosixSignal {
                                        signal,
                                        code,
                                        fault_address,
                                        ..
                                    } = stop
                                    else {
                                        break stop;
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        posix_runtime::PosixFault {
                                            signal,
                                            code,
                                            fault_address,
                                        },
                                        insn.address,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                self.set_reg("rsp", sp);
                                self.seed_memory(sp, &pc.to_le_bytes());
                            }
                            call_stack.push(CallFrame {
                                func_addr: cur_func_addr,
                                return_to: ReturnDestination::Native {
                                    block_id,
                                    insn_idx: insn_idx + 1,
                                    output: insn.output.clone(),
                                },
                                saved_temps: std::mem::take(&mut self.temps),
                                saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                                saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                                entry_sp: self.entry_sp,
                                resume_pc,
                                caller_sp,
                                windows: None,
                                posix_saved,
                                saved_wasm_locals: BTreeMap::new(),
                                saved_wasm_local_high_halves: BTreeMap::new(),
                                irq_saved_cpu: None,
                            });
                            self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            self.cpu.pc = target;
                            match deliver_posix_fault(
                                self,
                                runtime,
                                cur_func_addr,
                                fault,
                                target,
                                &mut funcs,
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                    }
                    if let Some(runtime) = windows {
                        if call_stack.len() >= max_call_depth {
                            break EmuStopReason::Halted(format!(
                                "Call-depth limit reached entering 0x{target:X}."
                            ));
                        }
                        let before = windows_seh::Registers::read(self);
                        let caller_sp = self.get_reg("rsp");
                        let Some(pc) = resume_pc else {
                            break EmuStopReason::Halted(
                                "Missing x86-64 call continuation.".into(),
                            );
                        };
                        let Some(sp) = caller_sp.checked_sub(8) else {
                            break EmuStopReason::Halted(
                                "x86-64 return slot is outside guest memory.".into(),
                            );
                        };
                        if let Err(stop) =
                            self.check_win_access(sp, 8, windows_seh::WinAccess::Write)
                        {
                            let Some((code, fault_insn, arguments)) = fault_info(&stop) else {
                                break stop;
                            };
                            trap_armed = false;
                            last_insn_addr = None;
                            checkpoint = None;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address: fault_insn,
                                control_pc: fault_insn,
                                kind: windows_seh::RaiseKind::Hardware { code, arguments },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                            continue;
                        }
                        if runtime.memory.page_is_executable(
                            target,
                            self.stack_base,
                            self.heap_cursor,
                        ) {
                            let epoch = runtime.memory.code_epoch();
                            if funcs
                                .get(&target)
                                .is_none_or(|loaded| loaded.epoch != epoch)
                            {
                                let is_exec = |addr| {
                                    runtime.memory.page_is_executable(
                                        addr,
                                        self.stack_base,
                                        self.heap_cursor,
                                    )
                                };
                                match LoadedFunction::load_from_ram(
                                    self,
                                    &is_exec,
                                    target,
                                    track_call_sites,
                                    epoch,
                                ) {
                                    Ok(loaded) => {
                                        funcs.insert(target, loaded);
                                    }
                                    Err(err) => break EmuStopReason::Halted(err),
                                }
                            }
                            self.set_reg("rsp", sp);
                            self.seed_memory(sp, &pc.to_le_bytes());
                            call_stack.push(CallFrame {
                                func_addr: cur_func_addr,
                                return_to: ReturnDestination::Native {
                                    block_id,
                                    insn_idx: insn_idx + 1,
                                    output: insn.output.clone(),
                                },
                                saved_temps: std::mem::take(&mut self.temps),
                                saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                                saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                                entry_sp: self.entry_sp,
                                resume_pc,
                                caller_sp: Some(caller_sp),
                                windows: Some(before),
                                posix_saved: None,
                                saved_wasm_locals: BTreeMap::new(),
                                saved_wasm_local_high_halves: BTreeMap::new(),
                                irq_saved_cpu: None,
                            });
                            self.entry_sp = Some(sp);
                            cur_func_addr = target;
                            block_id = funcs[&target].code.entry;
                            insn_idx = 0;
                            last_insn_addr = None;
                            continue;
                        }
                        self.set_reg("rsp", sp);
                        self.seed_memory(sp, &pc.to_le_bytes());
                        call_stack.push(CallFrame {
                            func_addr: cur_func_addr,
                            return_to: ReturnDestination::Native {
                                block_id,
                                insn_idx: insn_idx + 1,
                                output: insn.output.clone(),
                            },
                            saved_temps: std::mem::take(&mut self.temps),
                            saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                            saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                            entry_sp: self.entry_sp,
                            resume_pc,
                            caller_sp: Some(caller_sp),
                            windows: Some(before),
                            posix_saved: None,
                            saved_wasm_locals: BTreeMap::new(),
                            saved_wasm_local_high_halves: BTreeMap::new(),
                            irq_saved_cpu: None,
                        });
                        self.entry_sp = Some(sp);
                        trap_armed = false;
                        last_insn_addr = None;
                        checkpoint = None;
                        let (fault_code, fault_args) =
                            match self.check_win_access(target, 1, windows_seh::WinAccess::Execute)
                            {
                                Err(stop) => fault_info(&stop)
                                    .map_or((0xc000_0005, vec![8, target]), |(c, _, a)| (c, a)),
                                Ok(()) => (0xc000_0005, vec![8, target]),
                            };
                        self.cpu.pc = target;
                        let raise = windows_seh::RaiseSite {
                            function: target,
                            address: target,
                            control_pc: target,
                            kind: windows_seh::RaiseKind::Hardware {
                                code: fault_code,
                                arguments: fault_args,
                            },
                        };
                        match deliver_exception(
                            self,
                            runtime,
                            raise,
                            &mut call_stack,
                            &mut funcs,
                            escaped.as_deref_mut(),
                        ) {
                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                            Err(reason) => break reason,
                        }
                        continue;
                    }
                    if funclet || call_stack.iter().any(|frame| frame.cpp_catch().is_some()) {
                        break EmuStopReason::Halted(format!(
                            "Unsupported call to 0x{target:X} in a Windows exception funclet."
                        ));
                    }
                    self.invalidate_flags();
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
                    let ret = match insn.inputs.first() {
                        Some(v) => match self.try_read_var(v) {
                            Ok(val) => val,
                            Err(reason) => {
                                if let Some(runtime) = windows {
                                    let Some((code, fault_insn, arguments)) = fault_info(&reason)
                                    else {
                                        break reason;
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == fault_insn
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                        self.x86_trap_flag = cp.x86_trap_flag;
                                        self.x86_resume_flag = cp.x86_resume_flag;
                                        self.x86_direction_flag = cp.x86_direction_flag;
                                        self.pending_dr6_hits = cp.pending_dr6_hits;
                                    }
                                    self.cpu.pc = fault_insn;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: fault_insn,
                                        control_pc: fault_insn,
                                        kind: windows_seh::RaiseKind::Hardware { code, arguments },
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                } else if let Some(runtime) = posix {
                                    let (fault, fault_pc) = match reason {
                                        EmuStopReason::UnhandledPosixSignal {
                                            signal,
                                            code,
                                            fault_address,
                                            ..
                                        } => (
                                            posix_runtime::PosixFault {
                                                signal,
                                                code,
                                                fault_address,
                                            },
                                            insn.address,
                                        ),
                                        _ => match runtime.fault_to_signal(&reason) {
                                            Some(pair) => pair,
                                            None => break reason,
                                        },
                                    };
                                    if let Some(cp) = checkpoint.take()
                                        && cp.address == insn.address
                                    {
                                        self.cpu = cp.cpu;
                                        self.register_high_halves = cp.register_high_halves;
                                        self.register_upper_lanes = cp.register_upper_lanes;
                                    }
                                    self.cpu.pc = fault_pc;
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        fault_pc,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                break reason;
                            }
                        },
                        None => self.get_reg(self.return_register_name()),
                    };
                    let xtensa_retw = if self.architecture == Architecture::Xtensa {
                        self.xtensa_last_retw.take()
                    } else {
                        None
                    };
                    let xtensa_saved_a2 = xtensa_retw.map(|_| self.get_reg("a2"));
                    let frame = call_stack.pop().expect("checked non-empty");
                    match resume(self, frame, &mut call_stack, &mut funcs, ret) {
                        Ok(next) => {
                            if let Some((inc, ret_val)) = xtensa_retw {
                                if let Some(saved_a2) = xtensa_saved_a2 {
                                    self.set_reg("a2", saved_a2);
                                }
                                let slot = usize::from(inc) + 2;
                                if slot < 16 {
                                    self.set_reg(&format!("a{slot}"), ret_val);
                                }
                            }
                            last_insn_addr = None;
                            (cur_func_addr, block_id, insn_idx) = next;
                        }
                        Err(reason) => break reason,
                    };
                    continue;
                }

                let trace_mem = if self.record_detailed_trace {
                    match insn.op {
                        Op::Load => Some((
                            insn.inputs
                                .first()
                                .map(|n| self.resolve_address(n))
                                .unwrap_or(0),
                            false,
                        )),
                        Op::Store if insn.inputs.len() >= 2 => {
                            Some((self.resolve_address(&insn.inputs[0]), true))
                        }
                        _ => None,
                    }
                } else {
                    None
                };

                if let Some(runtime) = posix
                    && insn.op == Op::CallOther
                {
                    match insn.note.as_deref() {
                        Some("pcodeop:x86_syscall") => {
                            let sysno = self.get_reg("rax");
                            match sysno {
                                0 => {
                                    // Linux x86_64 read(fd=rdi, buf=rsi, count=rdx)
                                    if let Some(rv) = self.eval_posix_read(
                                        self.get_reg("rdi"),
                                        self.get_reg("rsi"),
                                        self.get_reg("rdx"),
                                    ) {
                                        self.set_reg("rax", rv);
                                        self.cpu.pc = insn.address;
                                        self.step_count += 1;
                                        insn_idx += 1;
                                        continue;
                                    }
                                }
                                2 => {
                                    // Linux x86_64 open(path=rdi, flags=rsi, mode=rdx)
                                    let rv = self
                                        .eval_posix_open(self.get_reg("rdi"))
                                        .unwrap_or(u64::MAX);
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                3 => {
                                    // Linux x86_64 close(fd=rdi)
                                    let rv =
                                        self.eval_posix_close(self.get_reg("rdi")).unwrap_or(0);
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                9 => {
                                    // Linux x86_64 mmap(addr=rdi, len=rsi, prot=rdx, flags=r10, fd=r8, off=r9)
                                    let rv = runtime.memory.mmap(
                                        self,
                                        self.get_reg("rdi"),
                                        self.get_reg("rsi"),
                                        self.get_reg("rdx") as u32,
                                        self.get_reg("r10") as u32,
                                    );
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                10 => {
                                    // Linux x86_64 mprotect(addr=rdi, len=rsi, prot=rdx)
                                    let rv = runtime.memory.mprotect(
                                        self.get_reg("rdi"),
                                        self.get_reg("rsi"),
                                        self.get_reg("rdx") as u32,
                                        self.stack_base,
                                        self.heap_cursor,
                                    );
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                11 => {
                                    // Linux x86_64 munmap(addr=rdi, len=rsi)
                                    let rv = runtime
                                        .memory
                                        .munmap(self.get_reg("rdi"), self.get_reg("rsi"));
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                13 => {
                                    // Linux x86_64 rt_sigaction(signum=rdi, act=rsi, oldact=rdx, sigsetsize=r10)
                                    let rv = runtime.sigaction(
                                        self,
                                        self.get_reg("rdi") as i32,
                                        self.get_reg("rsi"),
                                        self.get_reg("rdx"),
                                    );
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                96 => {
                                    // Linux x86_64 gettimeofday(tv=rdi, tz=rsi)
                                    let rv = self.eval_posix_gettimeofday(self.get_reg("rdi"));
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                101 => {
                                    // Linux x86_64 ptrace(request=rdi, pid=rsi, addr=rdx, data=r10)
                                    let rv = self.eval_posix_ptrace(self.get_reg("rdi"));
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                228 => {
                                    // Linux x86_64 clock_gettime(clk_id=rdi, tp=rsi)
                                    let rv = self.eval_posix_clock_gettime(self.get_reg("rsi"));
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                257 => {
                                    // Linux x86_64 openat(dirfd=rdi, path=rsi, flags=rdx, mode=r10)
                                    let rv = self
                                        .eval_posix_open(self.get_reg("rsi"))
                                        .unwrap_or(u64::MAX);
                                    self.set_reg("rax", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                                60 | 231 => {
                                    break EmuStopReason::Exited(self.get_reg("rdi") as u32);
                                }
                                _ => {}
                            }
                        }
                        Some("pcodeop:arm64_svc") => {
                            let is_darwin = matches!(
                                runtime.os,
                                posix_runtime::PosixOs::DarwinArm64
                                    | posix_runtime::PosixOs::DarwinX64
                            );
                            let sysno = self.get_reg(if is_darwin { "x16" } else { "x8" });
                            let is_sigaction =
                                (is_darwin && sysno == 46) || (!is_darwin && sysno == 134);
                            let is_exit = (!is_darwin && (sysno == 93 || sysno == 94))
                                || (is_darwin && sysno == 1);
                            if is_sigaction {
                                let rv = runtime.sigaction(
                                    self,
                                    self.get_reg("x0") as i32,
                                    self.get_reg("x1"),
                                    self.get_reg("x2"),
                                );
                                self.set_reg("x0", rv);
                                self.cpu.pc = insn.address;
                                self.step_count += 1;
                                insn_idx += 1;
                                continue;
                            } else if is_exit {
                                break EmuStopReason::Exited(self.get_reg("x0") as u32);
                            } else if !is_darwin {
                                let handled = match sysno {
                                    56 => Some(
                                        self.eval_posix_open(self.get_reg("x1"))
                                            .unwrap_or(u64::MAX),
                                    ),
                                    57 => {
                                        Some(self.eval_posix_close(self.get_reg("x0")).unwrap_or(0))
                                    }
                                    63 => self.eval_posix_read(
                                        self.get_reg("x0"),
                                        self.get_reg("x1"),
                                        self.get_reg("x2"),
                                    ),
                                    113 => Some(self.eval_posix_clock_gettime(self.get_reg("x1"))),
                                    117 => Some(self.eval_posix_ptrace(self.get_reg("x0"))),
                                    169 => Some(self.eval_posix_gettimeofday(self.get_reg("x0"))),
                                    _ => None,
                                };
                                if let Some(rv) = handled {
                                    self.set_reg("x0", rv);
                                    self.cpu.pc = insn.address;
                                    self.step_count += 1;
                                    insn_idx += 1;
                                    continue;
                                }
                            }
                        }
                        _ => {}
                    }
                }

                // Deterministic periodic / WFI IRQ scheduling + autonomous MMIO + bare-metal fault monitor.
                let is_wfi = (insn.op == Op::Nop && insn.note.as_deref() == Some("hint:wfi"))
                    || (insn.op == Op::CallOther
                        && insn.note.as_deref() == Some("pcodeop:tricore_wait"));
                if windows.is_none()
                    && posix.is_none()
                    && (insn_idx == 0 || last_insn_addr != Some(insn.address))
                    && call_stack.len() < max_call_depth
                    && let Some((vec_num, vec_base)) = self
                        .mmio_engine
                        .as_mut()
                        .and_then(|e| e.poll_irq_due(self.step_count, is_wfi))
                {
                    let raw_handler =
                        self.read_int(vec_base.wrapping_add(u64::from(vec_num) * 4), 4);
                    let handler =
                        if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
                            raw_handler & !1
                        } else {
                            raw_handler
                        };
                    if handler != 0
                        && let Some(detached) = detached_entry(self, handler)
                        && cache_function(self, handler, &mut funcs, detached).is_ok()
                    {
                        let saved_cpu = self.cpu.clone();
                        if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
                            let irq_sp = self.get_reg("sp").saturating_sub(32) & !7;
                            self.set_reg("sp", irq_sp);
                            self.set_reg("lr", 0xFFFF_FFF9);
                        }
                        if self
                            .fault_monitor
                            .as_ref()
                            .is_some_and(|m| m.check_shadow_stack)
                        {
                            self.shadow_call_stack.push(ShadowCallFrame {
                                expected_ret_pc: 0xFFFF_FFF9,
                                saved_lr_slots: BTreeSet::new(),
                            });
                        }
                        if let Some(engine) = self.mmio_engine.as_mut() {
                            engine.irq_events.push(crate::mmio_model::IrqDispatchEvent {
                                step: self.step_count,
                                from_pc: insn.address,
                                vector_num: vec_num,
                                handler_pc: handler,
                                via_wfi: is_wfi,
                            });
                        }
                        call_stack.push(CallFrame {
                            func_addr: cur_func_addr,
                            return_to: ReturnDestination::Native {
                                block_id,
                                insn_idx: insn_idx + usize::from(is_wfi),
                                output: None,
                            },
                            saved_temps: std::mem::take(&mut self.temps),
                            saved_temp_high_halves: std::mem::take(&mut self.temp_high_halves),
                            saved_temp_upper_lanes: std::mem::take(&mut self.temp_upper_lanes),
                            entry_sp: self.entry_sp,
                            resume_pc: None,
                            caller_sp: None,
                            windows: None,
                            posix_saved: None,
                            saved_wasm_locals: BTreeMap::new(),
                            saved_wasm_local_high_halves: BTreeMap::new(),
                            irq_saved_cpu: Some(saved_cpu),
                        });
                        self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                        cur_func_addr = handler;
                        block_id = funcs[&handler].code.entry;
                        insn_idx = 0;
                        last_insn_addr = None;
                        continue;
                    }
                }

                if windows.is_none()
                    && posix.is_none()
                    && insn.op == Op::Load
                    && self.mmio_engine.is_some()
                {
                    let addr = insn
                        .inputs
                        .first()
                        .map(|n| self.resolve_address(n))
                        .unwrap_or(0);
                    let out_size = insn.output.as_ref().map_or(4, |o| o.size).clamp(1, 8);
                    let has_seg = self
                        .backing
                        .as_ref()
                        .is_some_and(|s| s.segment_at(addr).is_some());
                    let handled_by_script = self.mmio.as_ref().is_some();
                    if !handled_by_script
                        && self
                            .mmio_engine
                            .as_ref()
                            .is_some_and(|e| e.is_mmio_address(addr, out_size, has_seg))
                    {
                        self.cpu.pc = insn.address;
                        self.step_count += 1;
                        if self.trace.len() < 50_000 {
                            self.trace.push(TraceStep {
                                step: self.step_count,
                                address: insn.address,
                            });
                        }
                        let cur_code = &funcs[&cur_func_addr].code;
                        let regs_snap = self.cpu.registers.clone();
                        let val = self.mmio_engine.as_mut().expect("checked").handle_read(
                            Some(cur_code),
                            block_id,
                            insn_idx,
                            addr,
                            insn.address,
                            out_size,
                            &regs_snap,
                        );
                        if let Some(out) = &insn.output {
                            self.write_var(out, val);
                        }
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, Some((addr, false)), None, None);
                        }
                        insn_idx += 1;
                        continue;
                    }
                    if !handled_by_script
                        && !has_seg
                        && let Some(mon) = &self.fault_monitor
                        && mon.check_unmapped_read
                        && !mon.ram_ranges.iter().any(|r| r.contains(addr))
                        && !mon.flash_ranges.iter().any(|r| r.contains(addr))
                        && !mon.allowed_mmio_ranges.iter().any(|r| r.contains(addr))
                        && !(mon.stack_min < mon.stack_max
                            && addr >= mon.stack_min
                            && addr <= mon.stack_max)
                    {
                        let evt = crate::mmio_model::FaultEvent {
                            kind: crate::mmio_model::FaultKind::UnmappedMemoryAccess,
                            pc: insn.address,
                            fault_addr: Some(addr),
                            step: self.step_count,
                            detail: format!(
                                "Unmapped memory read at 0x{addr:X} (PC 0x{:X})",
                                insn.address
                            ),
                        };
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, Some((addr, false)), None, None);
                        }
                        self.recorded_faults.push(evt.clone());
                        break EmuStopReason::Halted(evt.detail);
                    }
                }

                if windows.is_none()
                    && posix.is_none()
                    && insn.op == Op::Store
                    && insn.inputs.len() >= 2
                    && (self.mmio_engine.is_some() || self.fault_monitor.is_some())
                {
                    let addr = self.resolve_address(&insn.inputs[0]);
                    let val_node = &insn.inputs[1];
                    let val = self.read_var(val_node);
                    let has_seg = self
                        .backing
                        .as_ref()
                        .is_some_and(|s| s.segment_at(addr).is_some());
                    let is_mmio = self.mmio.is_none()
                        && self
                            .mmio_engine
                            .as_ref()
                            .is_some_and(|e| e.is_mmio_address(addr, val_node.size, has_seg));
                    if is_mmio {
                        if let Some(mon) = &self.fault_monitor
                            && mon.check_illegal_mmio_write
                            && !mon.allowed_mmio_ranges.iter().any(|r| r.contains(addr))
                        {
                            let evt = crate::mmio_model::FaultEvent {
                                kind: crate::mmio_model::FaultKind::IllegalMmioWrite,
                                pc: insn.address,
                                fault_addr: Some(addr),
                                step: self.step_count,
                                detail: format!(
                                    "Illegal MMIO write to 0x{addr:X} at PC 0x{:X}",
                                    insn.address
                                ),
                            };
                            if self.record_detailed_trace {
                                self.push_detailed_trace_event(
                                    &insn,
                                    Some((addr, true)),
                                    None,
                                    None,
                                );
                            }
                            self.recorded_faults.push(evt.clone());
                            break EmuStopReason::Halted(evt.detail);
                        }
                        self.cpu.pc = insn.address;
                        self.step_count += 1;
                        if self.trace.len() < 50_000 {
                            self.trace.push(TraceStep {
                                step: self.step_count,
                                address: insn.address,
                            });
                        }
                        let ram_ranges = self
                            .fault_monitor
                            .as_ref()
                            .map(|m| m.ram_ranges.clone())
                            .unwrap_or_else(|| {
                                vec![crate::mmio_model::MmioRange {
                                    start: 0x2000_0000,
                                    end: 0x3FFF_FFFF,
                                }]
                            });
                        let pending_dma = if let Some(engine) = self.mmio_engine.as_mut() {
                            engine.handle_write(
                                addr,
                                insn.address,
                                self.step_count,
                                val_node.size,
                                val,
                                &ram_ranges,
                            );
                            std::mem::take(&mut engine.pending_dma_ram_writes)
                        } else {
                            Vec::new()
                        };
                        for (dst, bytes) in pending_dma {
                            self.write_memory(dst, &bytes);
                        }
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, Some((addr, true)), None, None);
                        }
                        insn_idx += 1;
                        continue;
                    }
                    if let Some(mon) = self.fault_monitor.clone() {
                        if mon.check_flash_write
                            && mon.flash_ranges.iter().any(|r| r.contains(addr))
                        {
                            let evt = crate::mmio_model::FaultEvent {
                                kind: crate::mmio_model::FaultKind::ReadOnlyFlashWrite,
                                pc: insn.address,
                                fault_addr: Some(addr),
                                step: self.step_count,
                                detail: format!(
                                    "Write to read-only Flash at 0x{addr:X} (PC 0x{:X})",
                                    insn.address
                                ),
                            };
                            if self.record_detailed_trace {
                                self.push_detailed_trace_event(
                                    &insn,
                                    Some((addr, true)),
                                    None,
                                    None,
                                );
                            }
                            self.recorded_faults.push(evt.clone());
                            break EmuStopReason::Halted(evt.detail);
                        }
                        if mon.check_illegal_mmio_write
                            && addr >= 0x4000_0000
                            && !mon.ram_ranges.iter().any(|r| r.contains(addr))
                            && !mon.allowed_mmio_ranges.iter().any(|r| r.contains(addr))
                            && !(mon.stack_min < mon.stack_max
                                && addr >= mon.stack_min
                                && addr <= mon.stack_max)
                        {
                            let evt = crate::mmio_model::FaultEvent {
                                kind: crate::mmio_model::FaultKind::IllegalMmioWrite,
                                pc: insn.address,
                                fault_addr: Some(addr),
                                step: self.step_count,
                                detail: format!(
                                    "Write to illegal peripheral/MMIO 0x{addr:X} (PC 0x{:X})",
                                    insn.address
                                ),
                            };
                            if self.record_detailed_trace {
                                self.push_detailed_trace_event(
                                    &insn,
                                    Some((addr, true)),
                                    None,
                                    None,
                                );
                            }
                            self.recorded_faults.push(evt.clone());
                            break EmuStopReason::Halted(evt.detail);
                        }
                        if mon.check_oob_ram_write
                            && !mon.ram_ranges.iter().any(|r| r.contains(addr))
                            && !mon.allowed_mmio_ranges.iter().any(|r| r.contains(addr))
                            && !(mon.stack_min < mon.stack_max
                                && addr >= mon.stack_min
                                && addr <= mon.stack_max)
                        {
                            let evt = crate::mmio_model::FaultEvent {
                                kind: crate::mmio_model::FaultKind::OutOfBoundsRamWrite,
                                pc: insn.address,
                                fault_addr: Some(addr),
                                step: self.step_count,
                                detail: format!(
                                    "Out-of-bounds RAM write to 0x{addr:X} (PC 0x{:X})",
                                    insn.address
                                ),
                            };
                            if self.record_detailed_trace {
                                self.push_detailed_trace_event(
                                    &insn,
                                    Some((addr, true)),
                                    None,
                                    None,
                                );
                            }
                            self.recorded_faults.push(evt.clone());
                            break EmuStopReason::Halted(evt.detail);
                        }
                        if mon.check_shadow_stack {
                            let store_w = u64::from(val_node.size.clamp(1, 8));
                            let ptr_w = u64::from(self.architecture.bits() / 8).max(4);
                            let mut corrupted = false;
                            for frame in &self.shadow_call_stack {
                                for &slot in &frame.saved_lr_slots {
                                    if addr < slot + ptr_w && addr + store_w > slot {
                                        let expected = frame.expected_ret_pc;
                                        if store_w < ptr_w
                                            || (val != expected && val != (expected | 1))
                                        {
                                            corrupted = true;
                                            break;
                                        }
                                    }
                                }
                                if corrupted {
                                    break;
                                }
                            }
                            if corrupted {
                                let evt = crate::mmio_model::FaultEvent {
                                    kind: crate::mmio_model::FaultKind::ReturnAddressCorruption,
                                    pc: insn.address,
                                    fault_addr: Some(addr),
                                    step: self.step_count,
                                    detail: format!(
                                        "Saved return address corrupted at stack slot 0x{addr:X} (PC 0x{:X})",
                                        insn.address
                                    ),
                                };
                                if self.record_detailed_trace {
                                    self.push_detailed_trace_event(
                                        &insn,
                                        Some((addr, true)),
                                        None,
                                        None,
                                    );
                                }
                                self.recorded_faults.push(evt.clone());
                                break EmuStopReason::Halted(evt.detail);
                            }
                            let cur_sp = self.get_reg(stack_register(self.architecture));
                            if store_w >= 4
                                && mon.stack_min < mon.stack_max
                                && addr >= mon.stack_min
                                && addr <= mon.stack_max
                                && addr.abs_diff(cur_sp) <= 256
                                && let Some(top) = self.shadow_call_stack.last_mut()
                                && top.expected_ret_pc != 0
                                && (top.expected_ret_pc < 0xF000_0000
                                    || top.expected_ret_pc == 0xFFFF_FFFE)
                                && (val == top.expected_ret_pc || val == (top.expected_ret_pc | 1))
                            {
                                top.saved_lr_slots.insert(addr);
                            }
                        }
                    }
                }

                if let Some(mon) = &self.fault_monitor
                    && mon.check_div_zero
                    && matches!(insn.op, Op::UDiv | Op::SDiv | Op::URem | Op::SRem)
                    && insn.inputs.get(1).is_some_and(|d| self.read_var(d) == 0)
                {
                    let evt = crate::mmio_model::FaultEvent {
                        kind: crate::mmio_model::FaultKind::DivideByZero,
                        pc: insn.address,
                        fault_addr: None,
                        step: self.step_count,
                        detail: format!("Divide by zero at PC 0x{:X}", insn.address),
                    };
                    if self.record_detailed_trace {
                        self.push_detailed_trace_event(&insn, None, None, None);
                    }
                    self.recorded_faults.push(evt.clone());
                    break EmuStopReason::Halted(evt.detail);
                }

                let cur_func = &funcs[&cur_func_addr];
                match self.exec_insn(&cur_func.code, block_id, &insn, &cur_func.blocks) {
                    StepControl::Next
                        if matches!(insn.op, Op::Unimplemented | Op::Opaque)
                            && call_stack.iter().any(|frame| frame.cpp_catch().is_some()) =>
                    {
                        break EmuStopReason::Halted(format!(
                            "Unlifted instruction in a C++ catch at 0x{:X}.",
                            insn.address
                        ));
                    }
                    StepControl::Next => {
                        if let Some(reason) = self.check_post_step_faults(&insn) {
                            break reason;
                        }
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, trace_mem, None, None);
                        }
                        insn_idx += 1;
                    }
                    StepControl::JumpBlock(next) => {
                        let bt = funcs[&cur_func_addr]
                            .code
                            .blocks
                            .get(next)
                            .map(|b| b.start_address);
                        let taken = if insn.op == Op::CBranch {
                            Some(insn.inputs.get(1).is_some_and(|t| bt == Some(t.offset)))
                        } else {
                            None
                        };
                        if self.record_detailed_trace {
                            self.push_detailed_trace_event(&insn, trace_mem, bt, taken);
                        }
                        if matches!(insn.op, Op::Branch | Op::CBranch | Op::BranchInd) {
                            last_insn_addr = None;
                        }
                        block_id = next;
                        insn_idx = 0;
                    }
                    StepControl::Stop(
                        reason @ (EmuStopReason::X86DivideFault { .. }
                        | EmuStopReason::X86InvalidOpcode { .. }
                        | EmuStopReason::X86Breakpoint { .. }
                        | EmuStopReason::X86AccessViolation { .. }
                        | EmuStopReason::X86GuardPage { .. }
                        | EmuStopReason::UnhandledPosixSignal { .. }),
                    ) => {
                        if let Some(runtime) = windows {
                            let (code, address, arguments) =
                                fault_info(&reason).expect("matched fault");
                            if let Some(cp) = checkpoint.take()
                                && cp.address == address
                            {
                                self.cpu = cp.cpu;
                                self.register_high_halves = cp.register_high_halves;
                                self.register_upper_lanes = cp.register_upper_lanes;
                                self.x86_trap_flag = cp.x86_trap_flag;
                                self.x86_resume_flag = cp.x86_resume_flag;
                                self.x86_direction_flag = cp.x86_direction_flag;
                                self.pending_dr6_hits = cp.pending_dr6_hits;
                            }
                            self.cpu.pc = address;
                            trap_armed = false;
                            last_insn_addr = None;
                            let raise = windows_seh::RaiseSite {
                                function: cur_func_addr,
                                address,
                                control_pc: address,
                                kind: windows_seh::RaiseKind::Hardware { code, arguments },
                            };
                            match deliver_exception(
                                self,
                                runtime,
                                raise,
                                &mut call_stack,
                                &mut funcs,
                                escaped.as_deref_mut(),
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                        } else if let Some(runtime) = posix {
                            let (fault, fault_pc) = match reason {
                                EmuStopReason::UnhandledPosixSignal {
                                    signal,
                                    code,
                                    address,
                                    fault_address,
                                } => (
                                    posix_runtime::PosixFault {
                                        signal,
                                        code,
                                        fault_address,
                                    },
                                    address,
                                ),
                                _ => match runtime.fault_to_signal(&reason) {
                                    Some(pair) => pair,
                                    None => break reason,
                                },
                            };
                            if let Some(cp) = checkpoint.take()
                                && cp.address == insn.address
                            {
                                self.cpu = cp.cpu;
                                self.register_high_halves = cp.register_high_halves;
                                self.register_upper_lanes = cp.register_upper_lanes;
                            }
                            self.cpu.pc = fault_pc;
                            trap_armed = false;
                            last_insn_addr = None;
                            match deliver_posix_fault(
                                self,
                                runtime,
                                cur_func_addr,
                                fault,
                                fault_pc,
                                &mut funcs,
                            ) {
                                Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                Err(reason) => break reason,
                            }
                        } else {
                            break reason;
                        }
                    }
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target)) => {
                        if let Some((next_block, next_idx)) = funcs[&cur_func_addr].position(target)
                        {
                            block_id = next_block;
                            insn_idx = next_idx;
                            last_insn_addr = None;
                            continue;
                        }
                        let target =
                            windows.map_or(target, |runtime| runtime.import_target(self, target));
                        let target = self.stub_redirects.get(&target).copied().unwrap_or(target);
                        if let Some(stub) = self.call_stubs.get(&target).cloned() {
                            let value = stub(self);
                            if let Some(chk) = self.chk_fail.take() {
                                break EmuStopReason::CheckFailed {
                                    function: chk.function,
                                    address: chk.address,
                                };
                            }
                            if let Some(frame) = call_stack.pop() {
                                match resume(self, frame, &mut call_stack, &mut funcs, value) {
                                    Ok(next) => {
                                        last_insn_addr = None;
                                        (cur_func_addr, block_id, insn_idx) = next;
                                    }
                                    Err(reason) => break reason,
                                };
                                continue;
                            }
                            self.set_reg(self.return_register_name(), value);
                            break EmuStopReason::Returned(value);
                        }
                        // Also dispatch synthetic Win64 loader/export stubs reached via tail jump
                        let effective_tail_import = windows
                            .and_then(|rt| rt.import(target))
                            .or_else(|| self.synthetic_win_models.get(&target).copied())
                            .or_else(|| {
                                if let Some((lib, sym)) =
                                    self.synthetic_win_exports.get(&target).cloned()
                                {
                                    if self.track_wx_unpack {
                                        self.recorded_unpack_imports.push(
                                            zeus_formats::rebuild::RecoveredImport {
                                                slot_va: self.cpu.pc,
                                                thunk_va: Some(target),
                                                library: lib,
                                                symbol: sym,
                                                resolved_va: target,
                                            },
                                        );
                                    }
                                    Some(windows_seh::Import::External)
                                } else {
                                    None
                                }
                            });
                        if let Some(imp) = effective_tail_import {
                            let root_base = windows
                                .and_then(|rt| rt.root.layout.image_base)
                                .unwrap_or(0x1_4000_0000);
                            if let Some(value) = self.eval_synthetic_loader_api(imp, root_base) {
                                self.invalidate_flags();
                                if let Some(frame) = call_stack.pop() {
                                    match resume(self, frame, &mut call_stack, &mut funcs, value) {
                                        Ok(next) => {
                                            last_insn_addr = None;
                                            (cur_func_addr, block_id, insn_idx) = next;
                                        }
                                        Err(reason) => break reason,
                                    };
                                    continue;
                                }
                                self.set_reg("rax", value);
                                break EmuStopReason::Returned(value);
                            }
                        }
                        // This noreturn API can be reached by a tail transfer through the IAT.
                        if let Some(runtime) = windows {
                            match effective_tail_import {
                                Some(windows_seh::Import::ExitProcess) => {
                                    break EmuStopReason::Exited(self.get_reg("rcx") as u32);
                                }
                                Some(windows_seh::Import::Unmodeled) => {
                                    break runtime.unmodeled_import(target);
                                }
                                Some(windows_seh::Import::External) => {
                                    let value = 0;
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(
                                    ref imp @ (windows_seh::Import::SetErrorMode
                                    | windows_seh::Import::SetUnhandledExceptionFilter
                                    | windows_seh::Import::VirtualAlloc
                                    | windows_seh::Import::VirtualFree),
                                ) => {
                                    let value = match imp {
                                        windows_seh::Import::SetErrorMode => u64::from(
                                            runtime.set_error_mode(self.get_reg("rcx") as u32),
                                        ),
                                        windows_seh::Import::SetUnhandledExceptionFilter => runtime
                                            .set_unhandled_exception_filter(self.get_reg("rcx")),
                                        windows_seh::Import::VirtualAlloc => runtime
                                            .memory
                                            .virtual_alloc(
                                                self.get_reg("rcx"),
                                                self.get_reg("rdx"),
                                                self.get_reg("r8") as u32,
                                                self.get_reg("r9") as u32,
                                            )
                                            .unwrap_or(0),
                                        windows_seh::Import::VirtualFree => {
                                            u64::from(runtime.memory.virtual_free(
                                                self.get_reg("rcx"),
                                                self.get_reg("rdx"),
                                                self.get_reg("r8") as u32,
                                            ))
                                        }
                                        _ => unreachable!(),
                                    };
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(
                                    windows_seh::Import::RtlRestoreContext
                                    | windows_seh::Import::NtContinue,
                                ) => {
                                    let ctx_ptr = self.get_reg("rcx");
                                    if let Err(stop) = self.check_win_access(
                                        ctx_ptr,
                                        0x4d0,
                                        windows_seh::WinAccess::Read,
                                    ) {
                                        let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                        else {
                                            break stop;
                                        };
                                        trap_armed = false;
                                        last_insn_addr = None;
                                        checkpoint = None;
                                        let raise = windows_seh::RaiseSite {
                                            function: cur_func_addr,
                                            address: fault_insn,
                                            control_pc: fault_insn,
                                            kind: windows_seh::RaiseKind::Hardware {
                                                code,
                                                arguments,
                                            },
                                        };
                                        match deliver_exception(
                                            self,
                                            runtime,
                                            raise,
                                            &mut call_stack,
                                            &mut funcs,
                                            escaped.as_deref_mut(),
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let raw = self.read_memory(ctx_ptr, 0x4d0);
                                    let bytes: [u8; 0x4d0] = raw.try_into().expect("0x4d0 bytes");
                                    let restored = match windows_seh::restore_context(self, &bytes)
                                    {
                                        Ok(restored) => restored,
                                        Err(reason) => break reason,
                                    };
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    match resume_windows_frame(
                                        self,
                                        runtime,
                                        &mut call_stack,
                                        &mut funcs,
                                        cur_func_addr,
                                        restored,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                Some(windows_seh::Import::ExceptionPtr(op)) => {
                                    let value = match runtime.exception_ptrs.apply(
                                        op,
                                        self,
                                        runtime,
                                        &call_stack,
                                        max_call_depth,
                                    ) {
                                        Ok(value) => value.unwrap_or_else(|| self.get_reg("rax")),
                                        Err(reason) => break reason,
                                    };
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(windows_seh::Import::VirtualProtect) => {
                                    let old_ptr = self.get_reg("r9");
                                    if let Err(stop) = self.check_win_access(
                                        old_ptr,
                                        4,
                                        windows_seh::WinAccess::Write,
                                    ) {
                                        let Some((code, fault_insn, arguments)) = fault_info(&stop)
                                        else {
                                            break stop;
                                        };
                                        trap_armed = false;
                                        last_insn_addr = None;
                                        checkpoint = None;
                                        let raise = windows_seh::RaiseSite {
                                            function: cur_func_addr,
                                            address: fault_insn,
                                            control_pc: fault_insn,
                                            kind: windows_seh::RaiseKind::Hardware {
                                                code,
                                                arguments,
                                            },
                                        };
                                        match deliver_exception(
                                            self,
                                            runtime,
                                            raise,
                                            &mut call_stack,
                                            &mut funcs,
                                            escaped.as_deref_mut(),
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let value = if let Some(prev) = runtime.memory.virtual_protect(
                                        self.get_reg("rcx"),
                                        self.get_reg("rdx"),
                                        self.get_reg("r8") as u32,
                                        self.stack_base,
                                        self.heap_cursor,
                                    ) {
                                        self.write_memory(old_ptr, &prev.to_le_bytes());
                                        1
                                    } else {
                                        0
                                    };
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        };
                                        continue;
                                    }
                                    self.set_reg("rax", value);
                                    break EmuStopReason::Returned(value);
                                }
                                Some(windows_seh::Import::RtlRaiseStatus) => {
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let raise = windows_seh::RaiseSite {
                                        function: cur_func_addr,
                                        address: insn.address,
                                        control_pc: insn.address,
                                        kind: windows_seh::RaiseKind::RtlStatus,
                                    };
                                    match deliver_exception(
                                        self,
                                        runtime,
                                        raise,
                                        &mut call_stack,
                                        &mut funcs,
                                        escaped.as_deref_mut(),
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                Some(windows_seh::Import::RtlUnwindEx) => {
                                    let target_frame = self.get_reg("rcx");
                                    let target_ip = self.get_reg("rdx");
                                    let record_ptr = self.get_reg("r8");
                                    let return_value = self.get_reg("r9");
                                    let orig_ctx_ptr =
                                        self.read_int(self.get_reg("rsp").wrapping_add(0x28), 8);
                                    if orig_ctx_ptr != 0
                                        && self
                                            .check_win_access(
                                                orig_ctx_ptr,
                                                0x4d0,
                                                windows_seh::WinAccess::Write,
                                            )
                                            .is_ok()
                                    {
                                        let ctx = windows_seh::capture_context(self, insn.address);
                                        self.write_memory(orig_ctx_ptr, &ctx);
                                    }
                                    let req = windows_seh::UnwindRequest {
                                        target_frame,
                                        target_ip,
                                        record_ptr,
                                        return_value,
                                    };
                                    if funclet {
                                        runtime.request_unwind(req);
                                        self.set_reg("rax", 0);
                                        break EmuStopReason::Returned(0);
                                    }
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    let dispatch = match windows_seh::unwind_direct(
                                        self,
                                        runtime,
                                        req,
                                        &call_stack,
                                        max_call_depth,
                                    ) {
                                        Ok(dispatch) => dispatch,
                                        Err(reason) => break reason,
                                    };
                                    let windows_seh::Dispatch::DirectUnwind {
                                        depth,
                                        landing,
                                        return_value,
                                        registers,
                                    } = dispatch
                                    else {
                                        unreachable!("unwind_direct only returns DirectUnwind");
                                    };
                                    CallFrame::unwind_to(self, &mut call_stack, depth);
                                    let old_rsp = self.get_reg("rsp");
                                    let old_rbp = self.get_reg("rbp");
                                    registers.restore(self);
                                    self.invalidate_flags();
                                    self.set_reg("rax", return_value);
                                    let frame_func = call_stack
                                        .get(depth.saturating_sub(1))
                                        .map_or(cur_func_addr, |frame| frame.func_addr);
                                    let new_rsp = self.get_reg("rsp");
                                    let new_rbp = self.get_reg("rbp");
                                    match resume_windows_frame(
                                        self,
                                        runtime,
                                        &mut call_stack,
                                        &mut funcs,
                                        frame_func,
                                        windows_seh::ResumeTarget {
                                            rip: landing,
                                            new_rsp,
                                            rsp_changed: new_rsp != old_rsp,
                                            rbp_changed: new_rbp != old_rbp,
                                        },
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                _ => {}
                            }
                        }
                        if let Some(runtime) = posix
                            && let Some(imp) = runtime.import(target)
                        {
                            let step = match runtime.run_import(
                                self,
                                imp,
                                insn.address,
                                cur_func_addr,
                                &call_stack,
                                max_call_depth,
                            ) {
                                Ok(step) => step,
                                Err(reason) => break reason,
                            };
                            last_insn_addr = None;
                            checkpoint = None;
                            match step {
                                posix_runtime::ImportOutcome::Exit(code) => {
                                    break EmuStopReason::Exited(code);
                                }
                                posix_runtime::ImportOutcome::Return(value) => {
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, value);
                                    break EmuStopReason::Returned(value);
                                }
                                posix_runtime::ImportOutcome::Transfer(transfer) => {
                                    match deliver_posix_catch(
                                        self,
                                        runtime,
                                        transfer,
                                        &mut call_stack,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                posix_runtime::ImportOutcome::RaiseFault(fault) => {
                                    self.invalidate_flags();
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                    let ret_addr = call_stack
                                        .last()
                                        .and_then(|c| c.resume_pc)
                                        .unwrap_or(self.cpu.pc);
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        ret_addr,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                                posix_runtime::ImportOutcome::SetJmp { env } => {
                                    if let Err(stop) =
                                        self.check_win_access(env, 8, windows_seh::WinAccess::Write)
                                    {
                                        let EmuStopReason::UnhandledPosixSignal {
                                            signal,
                                            code,
                                            fault_address,
                                            ..
                                        } = stop
                                        else {
                                            break stop;
                                        };
                                        match deliver_posix_fault(
                                            self,
                                            runtime,
                                            cur_func_addr,
                                            posix_runtime::PosixFault {
                                                signal,
                                                code,
                                                fault_address,
                                            },
                                            insn.address,
                                            &mut funcs,
                                        ) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    self.write_memory(env, &1u64.to_le_bytes());
                                    if let Some(frame) = call_stack.pop() {
                                        if let ReturnDestination::Native {
                                            block_id: ret_block,
                                            insn_idx: ret_insn,
                                            output,
                                        } = &frame.return_to
                                        {
                                            runtime.jmp_bufs.borrow_mut().insert(
                                                env,
                                                posix_runtime::JmpBufEntry {
                                                    invocation_id: posix_invocation_id,
                                                    func_addr: frame.func_addr,
                                                    call_depth: call_stack.len(),
                                                    block_id: *ret_block,
                                                    insn_idx: *ret_insn,
                                                    output: output.clone(),
                                                    caller_sp: frame.caller_sp,
                                                    entry_sp: frame.entry_sp,
                                                    saved_regs: frame.posix_saved,
                                                    saved_temps: frame.saved_temps.clone(),
                                                    saved_temp_high_halves: frame
                                                        .saved_temp_high_halves
                                                        .clone(),
                                                    saved_temp_upper_lanes: frame
                                                        .saved_temp_upper_lanes
                                                        .clone(),
                                                },
                                            );
                                        }
                                        self.invalidate_flags();
                                        match resume(self, frame, &mut call_stack, &mut funcs, 0) {
                                            Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, 0);
                                    break EmuStopReason::Returned(0);
                                }
                                posix_runtime::ImportOutcome::LongJmp { env, value } => {
                                    break EmuStopReason::PosixLongJmp { env, value };
                                }
                            }
                        }
                        let detached = detached_entry(self, target).or_else(|| {
                            // A direct branch can cross the interval split at a call target.
                            // Reuse the detached decoder for a confirmed instruction boundary.
                            (matches!(insn.op, Op::Branch | Op::CBranch)
                                && is_decoded_entry(target))
                            .then_some(true)
                        });
                        let Some(detached) = detached else {
                            if let Some(runtime) = windows {
                                if runtime.memory.page_is_executable(
                                    target,
                                    self.stack_base,
                                    self.heap_cursor,
                                ) {
                                    let epoch = runtime.memory.code_epoch();
                                    if funcs
                                        .get(&target)
                                        .is_none_or(|loaded| loaded.epoch != epoch)
                                    {
                                        let is_exec = |addr| {
                                            runtime.memory.page_is_executable(
                                                addr,
                                                self.stack_base,
                                                self.heap_cursor,
                                            )
                                        };
                                        match LoadedFunction::load_from_ram(
                                            self,
                                            &is_exec,
                                            target,
                                            track_call_sites,
                                            epoch,
                                        ) {
                                            Ok(loaded) => {
                                                funcs.insert(target, loaded);
                                            }
                                            Err(err) => break EmuStopReason::Halted(err),
                                        }
                                    }
                                    self.temps.clear();
                                    self.temp_high_halves.clear();
                                    self.temp_upper_lanes.clear();
                                    self.entry_sp =
                                        Some(self.get_reg(stack_register(self.architecture)));
                                    cur_func_addr = target;
                                    block_id = funcs[&target].code.entry;
                                    insn_idx = 0;
                                    last_insn_addr = None;
                                    continue;
                                }
                                trap_armed = false;
                                last_insn_addr = None;
                                checkpoint = None;
                                let (fault_code, fault_args) = match self.check_win_access(
                                    target,
                                    1,
                                    windows_seh::WinAccess::Execute,
                                ) {
                                    Err(stop) => fault_info(&stop)
                                        .map_or((0xc000_0005, vec![8, target]), |(c, _, a)| (c, a)),
                                    Ok(()) => (0xc000_0005, vec![8, target]),
                                };
                                self.cpu.pc = target;
                                let raise = windows_seh::RaiseSite {
                                    function: target,
                                    address: target,
                                    control_pc: target,
                                    kind: windows_seh::RaiseKind::Hardware {
                                        code: fault_code,
                                        arguments: fault_args,
                                    },
                                };
                                match deliver_exception(
                                    self,
                                    runtime,
                                    raise,
                                    &mut call_stack,
                                    &mut funcs,
                                    escaped.as_deref_mut(),
                                ) {
                                    Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                    Err(reason) => break reason,
                                }
                                continue;
                            }
                            if let Some(runtime) = posix {
                                if runtime.is_external_symbol(target) {
                                    let value = 0;
                                    self.invalidate_flags();
                                    if let Some(frame) = call_stack.pop() {
                                        match resume(
                                            self,
                                            frame,
                                            &mut call_stack,
                                            &mut funcs,
                                            value,
                                        ) {
                                            Ok(next) => {
                                                last_insn_addr = None;
                                                (cur_func_addr, block_id, insn_idx) = next;
                                            }
                                            Err(reason) => break reason,
                                        }
                                        continue;
                                    }
                                    let ret_reg = self.return_register_name();
                                    self.set_reg(ret_reg, value);
                                    break EmuStopReason::Returned(value);
                                }
                                if let Err(fault) = runtime.memory.check_access(
                                    target,
                                    1,
                                    posix_runtime::PosixAccess::Execute,
                                    self.stack_base,
                                    self.heap_cursor,
                                ) {
                                    trap_armed = false;
                                    last_insn_addr = None;
                                    checkpoint = None;
                                    self.cpu.pc = target;
                                    match deliver_posix_fault(
                                        self,
                                        runtime,
                                        cur_func_addr,
                                        fault,
                                        target,
                                        &mut funcs,
                                    ) {
                                        Ok(next) => (cur_func_addr, block_id, insn_idx) = next,
                                        Err(reason) => break reason,
                                    }
                                    continue;
                                }
                            }
                            break EmuStopReason::UnresolvedBranch(target);
                        };
                        cache_function(self, target, &mut funcs, detached).map_err(|error| {
                            format!("Could not lift tail target at 0x{target:X}. {error}")
                        })?;
                        // A tail transfer continues the current frame's return chain.
                        self.temps.clear();
                        self.temp_high_halves.clear();
                        self.temp_upper_lanes.clear();
                        self.entry_sp = Some(self.get_reg(stack_register(self.architecture)));
                        cur_func_addr = target;
                        block_id = funcs[&target].code.entry;
                        insn_idx = 0;
                        last_insn_addr = None;
                    }
                    StepControl::Stop(reason) => break reason,
                }
            };
            match reason {
                EmuStopReason::PosixLongJmp { env, value } => {
                    let Some(runtime) = posix else {
                        break 'dispatch_loop EmuStopReason::Halted(format!(
                            "Unexpected longjmp for 0x{env:X} outside POSIX runtime."
                        ));
                    };
                    let val = if value == 0 { 1 } else { value };
                    let Some(entry) = runtime.jmp_bufs.borrow().get(&env).cloned() else {
                        break 'dispatch_loop EmuStopReason::Halted(format!(
                            "longjmp() called with uninitialized jmp_buf 0x{env:X}."
                        ));
                    };
                    if entry.invocation_id != posix_invocation_id {
                        break 'dispatch_loop EmuStopReason::PosixLongJmp { env, value: val };
                    }
                    call_stack.truncate(entry.call_depth);
                    if let Some(saved) = entry.saved_regs {
                        saved.restore(self);
                    }
                    self.temps = entry.saved_temps;
                    self.temp_high_halves = entry.saved_temp_high_halves;
                    self.temp_upper_lanes = entry.saved_temp_upper_lanes;
                    self.entry_sp = entry.entry_sp;
                    if let Some(sp) = entry.caller_sp {
                        self.set_reg("rsp", sp);
                    }
                    self.invalidate_flags();
                    if let Some(out) = &entry.output {
                        self.write_var(out, val);
                    } else {
                        let ret_reg = self.return_register_name();
                        self.set_reg(ret_reg, val);
                    }
                    if let Err(err) = cache_function(self, entry.func_addr, &mut funcs, false) {
                        break 'dispatch_loop EmuStopReason::Halted(err);
                    }
                    cur_func_addr = entry.func_addr;
                    block_id = entry.block_id;
                    insn_idx = entry.insn_idx;
                    last_insn_addr = None;
                    checkpoint = None;
                    trap_armed = false;
                }
                other => break 'dispatch_loop other,
            }
        };
        if self.cached_functions_enabled {
            self.cached_functions = funcs;
        }
        Ok(stop)
    }
}
