use super::*;

impl ZirEmulator {
    /// Execute one ZIR instruction, returning `Ok(StepControl)`.
    pub(crate) fn exec_insn(
        &mut self,
        func: &ZirFunction,
        block_id: usize,
        insn: &ZirInsn,
        addr_to_block: &BTreeMap<u64, usize>,
    ) -> StepControl {
        if self.entry_sp.is_none() {
            self.enter_root_frame();
            if self
                .fault_monitor
                .as_ref()
                .is_some_and(|m| m.check_shadow_stack)
            {
                self.shadow_call_stack.clear();
                let link_reg = match self.architecture {
                    Architecture::TriCore => "a11",
                    Architecture::Rh850 => "r31",
                    Architecture::Arm64 => "x30",
                    _ => "lr",
                };
                let ret_pc = self.get_reg(link_reg);
                self.shadow_call_stack.push(ShadowCallFrame {
                    expected_ret_pc: ret_pc,
                    saved_lr_slots: BTreeSet::new(),
                });
            }
        }
        self.cpu.pc = insn.address;
        self.step_count += 1;
        if !self.track_wx_unpack && self.trace.len() < 50_000 {
            self.trace.push(TraceStep {
                step: self.step_count,
                address: insn.address,
            });
        }
        if let Op::X86Divide { signed } = insn.op {
            let ([low, high, divisor], Some(output)) = (insn.inputs.as_slice(), &insn.output)
            else {
                return StepControl::Stop(EmuStopReason::Halted(
                    "Invalid x86 division operation.".into(),
                ));
            };
            let value = match self.try_read_var(divisor) {
                Ok(v) => v,
                Err(stop) => return StepControl::Stop(stop),
            };
            let lo_val = match self.try_read_var(low) {
                Ok(v) => v,
                Err(stop) => return StepControl::Stop(stop),
            };
            let hi_val = match self.try_read_var(high) {
                Ok(v) => v,
                Err(stop) => return StepControl::Stop(stop),
            };
            if let Some(pair) = zeus_ir::x86::divide(signed, divisor.size, lo_val, hi_val, value) {
                if let Err(stop) = self.try_write_vector_value(output, pair) {
                    return StepControl::Stop(stop);
                }
                return StepControl::Next;
            }
            return StepControl::Stop(EmuStopReason::X86DivideFault {
                address: insn.address,
                zero_divisor: value == 0,
            });
        }
        if insn.op == Op::CallOther {
            return self.exec_callother(insn);
        }
        if matches!(insn.op, Op::Nop | Op::Phi) {
            return StepControl::Next;
        }
        if matches!(insn.op, Op::Vector(_))
            || insn
                .inputs
                .iter()
                .chain(insn.output.iter())
                .any(|node| node.size > 8)
        {
            return self.exec_vector(insn).unwrap_or_else(|| {
                self.unlifted_steps += 1;
                StepControl::Stop(EmuStopReason::Halted(format!(
                    "Unsupported wide operand at 0x{:x}: {:?}",
                    insn.address, insn.op,
                )))
            });
        }

        let in0_val = match insn.inputs.first() {
            Some(v) => match self.try_read_var(v) {
                Ok(val) => val,
                Err(stop) => return StepControl::Stop(stop),
            },
            None => 0,
        };
        let in1_val = match insn.inputs.get(1) {
            Some(v) => match self.try_read_var(v) {
                Ok(val) => val,
                Err(stop) => return StepControl::Stop(stop),
            },
            None => 0,
        };
        let out_size = insn.output.as_ref().map_or(8, |o| o.size);

        match insn.op {
            Op::Nop | Op::Phi => StepControl::Next,
            Op::X86InvalidOpcode => StepControl::Stop(EmuStopReason::X86InvalidOpcode {
                address: insn.address,
            }),
            Op::X86Breakpoint => StepControl::Stop(EmuStopReason::X86Breakpoint {
                address: insn.address,
            }),
            Op::X86Direction(set) => {
                self.x86_direction_flag = set;
                StepControl::Next
            }
            Op::X86String {
                op,
                repeat,
                elem_bytes,
            } => self.exec_x86_string(insn.address, op, repeat, elem_bytes),
            Op::Clobber => StepControl::Stop(EmuStopReason::Halted(format!(
                "Unsupported execution of an abstract clobber at 0x{:x}",
                insn.address,
            ))),
            Op::CallOther | Op::Vector(_) | Op::X86Divide { .. } => {
                unreachable!("handled before scalar execution")
            }
            Op::Atomic(aop) => self.exec_atomic_op(insn, aop, in1_val, out_size),
            Op::Unimplemented | Op::Opaque => {
                self.unlifted_steps += 1;
                StepControl::Next
            }
            Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FCmp
            | Op::IntToFloat
            | Op::FloatToInt => self.exec_float_and_conv(insn, in0_val, in1_val, out_size),
            Op::Branch | Op::CBranch | Op::BranchInd | Op::Call | Op::CallInd | Op::Return => {
                self.exec_control_and_call(func, block_id, insn, addr_to_block, in0_val, in1_val)
            }
            Op::Arm64Flags(_)
            | Op::Arm64Condition(_)
            | Op::X86Flags(_)
            | Op::X86Condition(_)
            | Op::UAddCarry
            | Op::InsertBits
            | Op::Copy
            | Op::Load
            | Op::Store => self.exec_mem_and_flags(insn, in0_val, in1_val, out_size),
            _ => self.exec_alu(insn, in0_val, in1_val, out_size),
        }
    }

    pub(super) fn exec_atomic_op(
        &mut self,
        insn: &ZirInsn,
        aop: zeus_ir::AtomicOp,
        in1_val: u64,
        out_size: u16,
    ) -> StepControl {
        let in1 = || in1_val;
        use zeus_ir::AtomicOp;
        if aop == AtomicOp::Fence {
            return StepControl::Next;
        }
        let ptr = insn
            .inputs
            .first()
            .map(|n| self.resolve_address(n))
            .unwrap_or(0);
        let bytes = match aop {
            AtomicOp::LoadAcquire | AtomicOp::LoadExclusive => out_size.clamp(1, 8),
            _ => insn
                .inputs
                .get(1)
                .map(|n| n.size)
                .unwrap_or(out_size)
                .clamp(1, 8),
        };
        let mask = mask_size(u64::MAX, bytes);
        let is_rv_signed = matches!(
            self.architecture,
            Architecture::RiscV32 | Architecture::RiscV64
        ) && bytes == 4;
        match aop {
            AtomicOp::Fence => unreachable!(),
            AtomicOp::LoadAcquire | AtomicOp::LoadExclusive => {
                if let Err(stop) =
                    self.check_win_access(ptr, usize::from(bytes), windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                if aop == AtomicOp::LoadExclusive {
                    self.rv_reservation = Some(ptr);
                }
                let raw = self.read_data_int(ptr, bytes);
                let val = if is_rv_signed {
                    raw as i32 as i64 as u64
                } else {
                    raw
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, val)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            AtomicOp::StoreRelease => {
                let val = in1();
                if let Err(stop) =
                    self.check_win_access(ptr, usize::from(bytes), windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                self.write_int(ptr, val & mask, bytes);
                StepControl::Next
            }
            AtomicOp::StoreExclusive => {
                let val = in1();
                let ok = self.rv_reservation == Some(ptr);
                self.rv_reservation = None;
                if ok {
                    if let Err(stop) = self.check_win_access(
                        ptr,
                        usize::from(bytes),
                        windows_seh::WinAccess::Write,
                    ) {
                        return StepControl::Stop(stop);
                    }
                    self.write_int(ptr, val & mask, bytes);
                    if let Some(out) = &insn.output
                        && let Err(stop) = self.try_write_var(out, 0)
                    {
                        return StepControl::Stop(stop);
                    }
                } else if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, 1)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            AtomicOp::CompareExchange => {
                let exp = in1() & mask;
                let des = match insn.inputs.get(2) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val & mask,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                if let Err(stop) =
                    self.check_win_access(ptr, usize::from(bytes), windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                let raw_old = self.read_data_int(ptr, bytes) & mask;
                if raw_old == exp {
                    if let Err(stop) = self.check_win_access(
                        ptr,
                        usize::from(bytes),
                        windows_seh::WinAccess::Write,
                    ) {
                        return StepControl::Stop(stop);
                    }
                    self.write_int(ptr, des, bytes);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, raw_old)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            AtomicOp::Exchange
            | AtomicOp::FetchAdd
            | AtomicOp::FetchSub
            | AtomicOp::FetchAnd
            | AtomicOp::FetchOr
            | AtomicOp::FetchXor
            | AtomicOp::FetchMin
            | AtomicOp::FetchMax
            | AtomicOp::FetchUMin
            | AtomicOp::FetchUMax => {
                let rhs = in1();
                if let Err(stop) =
                    self.check_win_access(ptr, usize::from(bytes), windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) =
                    self.check_win_access(ptr, usize::from(bytes), windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let raw_old = self.read_data_int(ptr, bytes) & mask;
                let old_sext = if is_rv_signed {
                    raw_old as i32 as i64 as u64
                } else {
                    raw_old
                };
                let sign_ext = |v: u64| -> i64 {
                    let shift = 64 - u32::from(bytes) * 8;
                    ((v << shift) as i64) >> shift
                };
                let new_val = match aop {
                    AtomicOp::Exchange => rhs,
                    AtomicOp::FetchAdd => raw_old.wrapping_add(rhs),
                    AtomicOp::FetchSub => raw_old.wrapping_sub(rhs),
                    AtomicOp::FetchAnd => raw_old & rhs,
                    AtomicOp::FetchOr => raw_old | rhs,
                    AtomicOp::FetchXor => raw_old ^ rhs,
                    AtomicOp::FetchUMin => raw_old.min(rhs & mask),
                    AtomicOp::FetchUMax => raw_old.max(rhs & mask),
                    AtomicOp::FetchMin => {
                        if sign_ext(raw_old) <= sign_ext(rhs) {
                            raw_old
                        } else {
                            rhs
                        }
                    }
                    AtomicOp::FetchMax => {
                        if sign_ext(raw_old) >= sign_ext(rhs) {
                            raw_old
                        } else {
                            rhs
                        }
                    }
                    _ => unreachable!(),
                };
                self.write_int(ptr, new_val & mask, bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, old_sext)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
        }
    }

    pub(super) fn exec_mem_and_flags(
        &mut self,
        insn: &ZirInsn,
        in0_val: u64,
        in1_val: u64,
        out_size: u16,
    ) -> StepControl {
        let in0 = || in0_val;
        let in1 = || in1_val;
        match insn.op {
            Op::Arm64Flags(kind) => {
                let size = insn.inputs.first().map_or(0, |input| input.size);
                let value = kind.evaluate(in0(), in1(), size).unwrap_or(UNKNOWN_NZCV);
                self.write_arith(insn, value)
            }
            Op::Arm64Condition(condition) => match condition.evaluate(in0()) {
                Some(value) => self.write_arith(insn, u64::from(value)),
                None => StepControl::Stop(EmuStopReason::Halted(format!(
                    "NZCV is unknown for {} at 0x{:x}",
                    condition.suffix(),
                    insn.address,
                ))),
            },
            Op::X86Flags(kind) => {
                let size = insn.inputs.first().map_or(0, |input| input.size);
                let extra = match insn.inputs.get(2) {
                    Some(input) => match self.try_read_var(input) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                self.write_arith(insn, kind.evaluate(in0(), in1(), size, extra))
            }
            Op::X86Condition(condition) => match condition.evaluate(in0()) {
                Some(value) => self.write_arith(insn, u64::from(value)),
                None => StepControl::Stop(EmuStopReason::Halted(format!(
                    "x86 flags are unknown for {} at 0x{:x}",
                    condition.suffix(),
                    insn.address,
                ))),
            },
            Op::UAddCarry => {
                let width = insn.inputs[0].size;
                let sum = u128::from(in0()) + u128::from(in1());
                self.write_arith(
                    insn,
                    u64::from(sum > u128::from(mask_size(u64::MAX, width))),
                )
            }
            Op::InsertBits => {
                let width = insn.inputs[1].size;
                let offset = insn.inputs[2].offset as u32;
                let mask = mask_size(u64::MAX, width) << offset;
                self.write_arith(insn, (in0() & !mask) | ((in1() << offset) & mask))
            }
            Op::Copy => {
                let v = if insn.note.as_deref() == Some("addr_of")
                    && insn.inputs.first().is_some_and(|n| n.space == Space::Stack)
                {
                    self.resolve_address(&insn.inputs[0])
                } else {
                    in0()
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, v)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            Op::Load => {
                let addr = insn
                    .inputs
                    .first()
                    .map(|n| self.resolve_address(n))
                    .unwrap_or(0);
                if let Err(stop) = self.wasm_check_bounds(addr, usize::from(out_size)) {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) =
                    self.check_win_access(addr, usize::from(out_size), windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                let value = self
                    .mmio
                    .as_mut()
                    .map_or(Ok(None), |state| state.read(addr, out_size));
                let val = match value {
                    Ok(Some(value)) => value,
                    Ok(None) => self.read_data_int(addr, out_size),
                    Err(error) => return StepControl::Stop(EmuStopReason::Halted(error)),
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, val)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            Op::Store => {
                if insn.inputs.len() >= 2 {
                    let addr = self.resolve_address(&insn.inputs[0]);
                    let val_node = &insn.inputs[1];
                    let val = in1();
                    if let Err(stop) = self.wasm_check_bounds(addr, usize::from(val_node.size)) {
                        return StepControl::Stop(stop);
                    }
                    if let Err(stop) = self.check_win_access(
                        addr,
                        usize::from(val_node.size),
                        windows_seh::WinAccess::Write,
                    ) {
                        return StepControl::Stop(stop);
                    }
                    let write = self
                        .mmio
                        .as_mut()
                        .map_or(Ok(false), |state| state.write(addr, val_node.size, val));
                    match write {
                        Ok(true) => {}
                        Ok(false) => self.write_int(addr, val, val_node.size),
                        Err(error) => return StepControl::Stop(EmuStopReason::Halted(error)),
                    }
                }
                StepControl::Next
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn exec_float_and_conv(
        &mut self,
        insn: &ZirInsn,
        in0_val: u64,
        in1_val: u64,
        out_size: u16,
    ) -> StepControl {
        let in0 = || in0_val;
        let in1 = || in1_val;
        match insn.op {
            Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
                let bits = if out_size == 4 {
                    let (a, b) = (f32::from_bits(in0() as u32), f32::from_bits(in1() as u32));
                    let result = match insn.op {
                        Op::FAdd => a + b,
                        Op::FSub => a - b,
                        Op::FMul => a * b,
                        Op::FDiv => a / b,
                        _ => unreachable!(),
                    };
                    u64::from(result.to_bits())
                } else {
                    let (a, b) = (f64::from_bits(in0()), f64::from_bits(in1()));
                    let result = match insn.op {
                        Op::FAdd => a + b,
                        Op::FSub => a - b,
                        Op::FMul => a * b,
                        Op::FDiv => a / b,
                        _ => unreachable!(),
                    };
                    result.to_bits()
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
                    Some("unordered") => fa.is_nan() || fb.is_nan(),
                    Some("ordered") => !fa.is_nan() && !fb.is_nan(),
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
                let res = if self.architecture == Architecture::Thumb && out_size == 4 {
                    if insn.note.as_deref() == Some("unsigned") {
                        u64::from(fval as u32)
                    } else {
                        u64::from(fval as i32 as u32)
                    }
                } else if insn.note.as_deref() == Some("unsigned") {
                    fval.max(0.0) as u64
                } else {
                    (fval as i64) as u64
                };
                self.write_arith(insn, res)
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn exec_alu(
        &mut self,
        insn: &ZirInsn,
        in0_val: u64,
        in1_val: u64,
        out_size: u16,
    ) -> StepControl {
        let in0 = || in0_val;
        let in1 = || in1_val;
        match insn.op {
            Op::Add => self.write_arith(insn, in0().wrapping_add(in1())),
            Op::Sub => self.write_arith(insn, in0().wrapping_sub(in1())),
            Op::Mul => self.write_arith(insn, in0().wrapping_mul(in1())),
            Op::UMulH => {
                let sz = insn.inputs.first().map_or(out_size, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let a = u128::from(mask_size(in0(), sz));
                let b = u128::from(mask_size(in1(), sz));
                self.write_arith(insn, ((a * b) >> bits) as u64)
            }
            Op::SMulH => {
                let sz = insn.inputs.first().map_or(out_size, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let a = i128::from(sign_extend(in0(), sz));
                let b = i128::from(sign_extend(in1(), sz));
                self.write_arith(insn, ((a * b) >> bits) as u64)
            }
            Op::UDiv => {
                let d = in1();
                if self.architecture == Architecture::Wasm && d == 0 {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "wasm trap: integer divide by zero".into(),
                    ));
                }
                self.write_arith(insn, in0().checked_div(d).unwrap_or(0))
            }
            Op::URem => {
                let d = in1();
                if self.architecture == Architecture::Wasm && d == 0 {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "wasm trap: integer divide by zero".into(),
                    ));
                }
                self.write_arith(insn, in0().checked_rem(d).unwrap_or(0))
            }
            Op::SDiv => {
                let a = sign_extend(in0(), out_size);
                let b = sign_extend(in1(), out_size);
                if self.architecture == Architecture::Wasm {
                    if b == 0 {
                        return StepControl::Stop(EmuStopReason::Halted(
                            "wasm trap: integer divide by zero".into(),
                        ));
                    }
                    let overflow =
                        (out_size == 4 && (in0() as i32) == i32::MIN && (in1() as i32) == -1)
                            || (out_size != 4 && a == i64::MIN && b == -1);
                    if overflow {
                        return StepControl::Stop(EmuStopReason::Halted(
                            "wasm trap: integer overflow".into(),
                        ));
                    }
                }
                let res = if b == 0 { 0 } else { a.wrapping_div(b) as u64 };
                self.write_arith(insn, res)
            }
            Op::SRem => {
                let a = sign_extend(in0(), out_size);
                let b = sign_extend(in1(), out_size);
                if self.architecture == Architecture::Wasm && b == 0 {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "wasm trap: integer divide by zero".into(),
                    ));
                }
                let res = if b == 0 { 0 } else { a.wrapping_rem(b) as u64 };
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
                let f = match insn.inputs.get(2) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                self.write_arith(insn, if cond { t } else { f })
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn exec_control_and_call(
        &mut self,
        func: &ZirFunction,
        block_id: usize,
        insn: &ZirInsn,
        addr_to_block: &BTreeMap<u64, usize>,
        in0_val: u64,
        in1_val: u64,
    ) -> StepControl {
        let in0 = || in0_val;
        let in1 = || in1_val;
        match insn.op {
            Op::Branch => {
                let mut target = in0();
                if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
                    target &= !1;
                }
                if let Some(&dst) = addr_to_block.get(&target) {
                    StepControl::JumpBlock(dst)
                } else {
                    StepControl::Stop(EmuStopReason::UnresolvedBranch(target))
                }
            }
            Op::CBranch => {
                let cond = in0() != 0;
                let target = in1();
                let taken_block = addr_to_block.get(&target).copied();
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
                let raw_target = in0();
                let target = if matches!(self.architecture, Architecture::Arm | Architecture::Thumb)
                {
                    raw_target & !1
                } else {
                    raw_target
                };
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
                    self.invalidate_flags();
                    0
                };
                if let Some(chk) = self.chk_fail.take() {
                    return StepControl::Stop(EmuStopReason::CheckFailed {
                        function: chk.function,
                        address: chk.address,
                    });
                }
                if let Some(out) = &insn.output {
                    self.write_var(out, ret_val);
                } else {
                    let ret_reg = self.return_register_name();
                    self.set_reg(ret_reg, ret_val);
                }
                StepControl::Next
            }
            Op::Return => {
                if self.architecture == Architecture::Xtensa
                    && let Some((_, ret_val)) = self.xtensa_last_retw.take()
                {
                    return StepControl::Stop(EmuStopReason::Returned(ret_val));
                }
                if self.architecture == Architecture::Wasm
                    && let Some(cnt) = insn
                        .note
                        .as_deref()
                        .and_then(|n| n.strip_prefix("wasm_returns:"))
                        .and_then(|s| s.parse::<usize>().ok())
                {
                    self.wasm_multi_returns =
                        (0..cnt).map(|i| self.get_reg(&format!("r{i}"))).collect();
                }
                let ret = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => self.get_reg(self.return_register_name()),
                };
                StepControl::Stop(EmuStopReason::Returned(ret))
            }
            _ => unreachable!(),
        }
    }

    pub(super) fn write_arith(&mut self, insn: &ZirInsn, value: u64) -> StepControl {
        if let Some(out) = &insn.output
            && let Err(stop) = self.try_write_var(out, value)
        {
            return StepControl::Stop(stop);
        }
        StepControl::Next
    }

    pub(super) fn resolve_block_phis(&mut self, block: &zeus_ir::ZirBlock, prev_block: usize) {
        let Some(pred_idx) = block.predecessors.iter().position(|&p| p == prev_block) else {
            return;
        };
        let mut updates: Vec<(VarNode, u64)> = Vec::new();
        let mut vec_updates: Vec<(VarNode, [u64; 8])> = Vec::new();
        for insn in &block.insns {
            if insn.op != Op::Phi {
                continue;
            }
            if let (Some(out), Some(inp)) = (&insn.output, insn.inputs.get(pred_idx)) {
                if out.size > 8 || inp.size > 8 {
                    if let Ok(words) = self.try_read_vec512(inp) {
                        vec_updates.push((out.clone(), words));
                    }
                } else {
                    updates.push((out.clone(), self.read_var(inp)));
                }
            }
        }
        for (out, val) in updates {
            self.write_var(&out, val);
        }
        for (out, words) in vec_updates {
            let _ = self.try_write_vec512(&out, words);
        }
    }

    /// Execute `func` starting at its entry block until return, breakpoint, or step limit.
    pub fn run_function(&mut self, func: &ZirFunction) -> EmuResult {
        self.exception_events.clear();
        self.exception_events_truncated = false;
        self.wasi_stdout.clear();
        self.wasi_exit_code = None;
        self.wasm_multi_returns.clear();
        self.ssa_mode = func.is_ssa;
        self.ssa_values.clear();
        self.ssa_vec_values.clear();
        if func.blocks.is_empty() {
            return self.finish(EmuStopReason::Halted(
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
        let addr_to_block: BTreeMap<u64, usize> = func
            .blocks
            .iter()
            .map(|b| (b.start_address, b.id))
            .collect();
        let mut prev_block_id: Option<usize> = None;
        let mut block_id = func.entry;
        let mut insn_idx = 0usize;

        let stop = loop {
            if self.step_count >= self.max_steps {
                break EmuStopReason::StepLimitReached;
            }
            let Some(block) = func.blocks.get(block_id) else {
                break EmuStopReason::Halted(format!("Invalid block id {block_id}"));
            };
            if insn_idx == 0
                && let Some(prev) = prev_block_id
                && block.insns.iter().any(|i| i.op == Op::Phi)
            {
                self.resolve_block_phis(block, prev);
                prev_block_id = None;
            }
            if insn_idx >= block.insns.len() {
                if let Some(&next) = block.successors.first() {
                    prev_block_id = Some(block_id);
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
                    prev_block_id = Some(block_id);
                    block_id = next;
                    insn_idx = 0;
                }
                StepControl::Stop(reason) => break reason,
            }
        };
        self.finish(stop)
    }

    /// Normalize an imported symbol name (stripping PE `DLL!`, `@plt`, `$stub`, `__imp_`, leading `_`).
    pub fn normalize_libc_stub_name(name: &str) -> &str {
        let base = name.trim();
        let base = base.rsplit('!').next().unwrap_or(base);
        let base = base
            .strip_suffix("@plt.sec")
            .or_else(|| base.strip_suffix("@plt"))
            .or_else(|| base.strip_suffix("$stub"))
            .unwrap_or(base);
        let base = base.split('@').next().unwrap_or(base);
        let base = base
            .strip_prefix("__imp_")
            .or_else(|| base.strip_prefix("imp_"))
            .unwrap_or(base);
        base.strip_prefix('_').unwrap_or(base)
    }

    /// Returns true if `name` is handled by `register_certify_libc_stubs`.
    pub fn is_supported_certify_libc_stub(name: &str) -> bool {
        LibcStubKind::from_canonical(Self::normalize_libc_stub_name(name)).is_some()
            || LibcStubKind::from_canonical(
                name.trim()
                    .rsplit('!')
                    .next()
                    .unwrap_or(name.trim())
                    .split('@')
                    .next()
                    .unwrap_or(""),
            )
            .is_some()
    }

    /// Register pure-Rust ABI-aware stubs for standard libc memory/string/allocation imports.
    pub fn register_builtin_libc_stubs(&mut self, analysis: &Analysis) {
        self.register_libc_stubs_inner(analysis, false);
    }

    /// Register all deterministic libc + Win32 helper stubs for `zeus certify`, including
    /// symbols normally handled by `PosixRuntime` so heap/string calls match `driver.c`.
    pub fn register_certify_libc_stubs(&mut self, analysis: &Analysis) {
        self.register_libc_stubs_inner(analysis, true);
    }

    fn register_libc_stubs_inner(&mut self, analysis: &Analysis, include_posix_handled: bool) {
        let arch = analysis.layout.architecture;
        let format = analysis.layout.format;
        let make_stub = |canonical: &str, raw_name: &str, addr: u64| -> Option<CallStub> {
            if let Some(kind) = LibcStubKind::from_canonical(canonical).or_else(|| {
                LibcStubKind::from_canonical(raw_name.rsplit('!').next().unwrap_or(raw_name))
            }) {
                return Some(Arc::new(move |emu| eval_libc_stub(kind, emu, arch, format)));
            }
            if canonical.ends_with("_chk") {
                return chk_stub(canonical, addr, arch, format);
            }
            None
        };

        for sym in &analysis.layout.symbols {
            let Some(addr) = sym.address else {
                continue;
            };
            if self.call_stubs.contains_key(&addr) {
                continue;
            }
            if !include_posix_handled
                && let Some(os) = posix_runtime::PosixOs::from_layout(&analysis.layout)
                && posix_runtime::PosixRuntime::is_handled_symbol(&sym.name, os.is_darwin())
            {
                continue;
            }
            let canonical = Self::normalize_libc_stub_name(&sym.name);
            if let Some(s) = make_stub(canonical, &sym.name, addr) {
                self.register_call_stub(addr, s);
            }
        }
        if include_posix_handled {
            for (&got_va, imp_name) in &analysis.layout.elf_got_imports {
                if self.call_stubs.contains_key(&got_va) {
                    continue;
                }
                let canonical = Self::normalize_libc_stub_name(imp_name);
                if let Some(s) = make_stub(canonical, imp_name, got_va) {
                    self.register_call_stub(got_va, s);
                    if self.read_int(got_va, 8) == 0 {
                        self.seed_memory(got_va, &got_va.to_le_bytes());
                    }
                }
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
        self.run_with_images(analysis, &[], entry_addr, max_call_depth, false)
    }

    pub(super) fn run_with_images(
        &mut self,
        analysis: &Analysis,
        modules: &[WindowsModule],
        entry_addr: u64,
        max_call_depth: usize,
        initialize_executable: bool,
    ) -> Result<EmuResult, String> {
        self.run_with_workspace_images(
            analysis,
            modules,
            &[],
            entry_addr,
            max_call_depth,
            initialize_executable,
        )
    }

    pub(super) fn run_with_workspace_images(
        &mut self,
        analysis: &Analysis,
        modules: &[WindowsModule],
        extra: &[&Analysis],
        entry_addr: u64,
        max_call_depth: usize,
        initialize_executable: bool,
    ) -> Result<EmuResult, String> {
        let norm_entry = if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
            entry_addr & !1
        } else {
            entry_addr
        };
        let enclosing_fn = std::iter::once(analysis)
            .chain(extra.iter().copied())
            .find_map(|img| img.function(norm_entry).map(|f| (img, f)));
        let mut entry_is_detached = false;
        let entry_addr = if let Some((_, f)) = enclosing_fn.filter(|(_, f)| f.start == norm_entry) {
            f.start
        } else if let Some((img, f)) = enclosing_fn {
            // Reject mid-instruction or undecoded offsets inside a recognized function.
            let at_boundary = img.layout.function_starts.contains(&norm_entry)
                || img
                    .instruction_index(norm_entry)
                    .and_then(|i| img.decode_instruction_at_index(i))
                    .is_some_and(|r| r.address == norm_entry && r.mnemonic != ".byte")
                || img.function_body(f, 24_000).is_ok_and(|body| {
                    body.instructions
                        .binary_search_by_key(&norm_entry, |r| r.address)
                        .ok()
                        .and_then(|i| body.instructions.get(i))
                        .is_some_and(|r| r.mnemonic != ".byte")
                });
            if !at_boundary {
                return Err(format!(
                    "Entry address 0x{entry_addr:X} is not a decoded instruction boundary in {}.",
                    f.name
                ));
            }
            entry_is_detached = true;
            norm_entry
        } else {
            let is_exec = std::iter::once(analysis)
                .chain(extra.iter().copied())
                .any(|img| {
                    img.layout.section(norm_entry).is_some_and(|s| {
                        s.executable && img.layout.contains_file_address(s, norm_entry)
                    })
                });
            if !is_exec {
                return Err(format!("No recognized function at 0x{entry_addr:X}."));
            }
            entry_is_detached = true;
            norm_entry
        };
        self.exception_events.clear();
        self.exception_events_truncated = false;
        self.wasi_stdout.clear();
        self.wasi_exit_code = None;
        self.wasm_multi_returns.clear();
        if analysis.layout.architecture == Architecture::Wasm
            && let Some(wasm) = analysis.layout.wasm.as_deref()
        {
            if self.backing.is_none() {
                self.backing = Some(AddressSpace::from_source(
                    analysis.bytes.clone(),
                    &analysis.layout,
                ));
            }
            self.wasm_module = Some(wasm.clone());
            self.wasm_globals = wasm.globals.iter().map(|g| g.init_value).collect();
            self.wasm_memory_pages = wasm.memories.first().map_or(1, |m| m.min_pages.max(1));
            self.wasm_memory_max_pages = wasm.memories.first().and_then(|m| m.max_pages);
        } else {
            self.wasm_module = None;
            self.wasm_globals.clear();
        }
        self.windows_modules = modules
            .iter()
            .map(|module| {
                let image = module.analysis();
                (
                    module.mapped_range().start,
                    AddressSpace::from_source(image.bytes.clone(), &image.layout),
                )
            })
            .collect();
        if self.track_wx_unpack
            && analysis.layout.format == "PE"
            && analysis.layout.architecture == Architecture::X86_64
        {
            self.seed_synthetic_win64_peb(analysis);
        }
        let runtime = windows_seh::Runtime::for_workspace_images(analysis, modules, extra, self);
        if self.track_wx_unpack
            && analysis.layout.format == "PE"
            && analysis.layout.architecture == Architecture::X86_64
            && let Some(rt) = runtime.as_ref()
        {
            let pe_end = analysis
                .layout
                .sections
                .iter()
                .map(|s| s.address.saturating_add(s.size))
                .max()
                .unwrap_or_else(|| {
                    analysis
                        .layout
                        .image_base
                        .unwrap_or(0x1_4000_0000)
                        .saturating_add(0x1_0000)
                });
            rt.memory
                .set_virtual_cursor(pe_end.next_multiple_of(0x1_0000));
        }
        let posix = runtime
            .is_none()
            .then(|| posix_runtime::PosixRuntime::for_images(analysis, extra, self))
            .flatten();
        self.win_memory = runtime.as_ref().map(|rt| rt.memory.clone());
        self.posix_memory = posix.as_ref().map(|rt| rt.memory.clone());
        if let Some(runtime) = runtime.as_ref() {
            let mut dependencies = windows_image::initialization_order(modules);
            dependencies.retain(|module| module.analysis().layout.pe_is_dll);
            let executable =
                (initialize_executable && !analysis.layout.pe_is_dll).then_some(analysis);
            // The Win64 loader skips TLS for DLLs with neither an import nor an
            // IAT directory RVA, while still calling their process-attach entry.
            let startup_tls =
                |image: &Analysis| !image.layout.pe_is_dll || image.layout.pe_has_import_or_iat;
            self.initialize_windows_tls(
                executable
                    .into_iter()
                    .chain(dependencies.iter().map(|module| module.analysis()))
                    .filter(|image| startup_tls(image)),
            )?;
            let startup = dependencies
                .iter()
                .map(|module| (module.analysis(), Some(module.name())))
                .chain(executable.map(|image| (image, None)));
            for (image, dll_name) in startup {
                let layout = &image.layout;
                let dll_entry = layout.entry.filter(|_| layout.pe_is_dll);
                let callbacks = if startup_tls(image) {
                    layout.pe_tls_callbacks.as_slice()
                } else {
                    &[]
                };
                if dll_entry.is_none() && callbacks.is_empty() {
                    continue;
                }
                let parent = windows_seh::Registers::read(self);
                let arguments = [layout.image_base.unwrap_or_default(), 1, 0, 0];
                for address in callbacks.iter().copied().chain(dll_entry) {
                    match self.run_windows_funclet(
                        runtime,
                        max_call_depth,
                        &parent,
                        address,
                        arguments,
                    ) {
                        Ok(0) => {
                            if let Some(name) = dll_name
                                && Some(address) == dll_entry
                            {
                                self.win_memory = None;
                                return Ok(self.finish(EmuStopReason::Halted(format!(
                                    "DLL process attach was rejected by {name}."
                                ))));
                            }
                        }
                        Ok(_) => {}
                        Err(reason) => {
                            self.win_memory = None;
                            return Ok(self.finish(reason));
                        }
                    }
                }
            }
        }
        let stop = self.run_interprocedurally_with_images(
            analysis,
            extra,
            entry_addr,
            max_call_depth,
            runtime.as_ref(),
            posix.as_ref(),
            entry_is_detached,
            None,
        );
        self.win_memory = None;
        self.posix_memory = None;
        self.x86_trap_flag = false;
        self.x86_resume_flag = false;
        self.x86_direction_flag = false;
        self.pending_dr6_hits = 0;
        self.x86_dr = [0; 4];
        self.x86_dr6 = 0;
        self.x86_dr7 = 0;
        let stop = match stop? {
            EmuStopReason::PosixLongJmp { env, .. } => EmuStopReason::Halted(format!(
                "longjmp() exited outer frame for jmp_buf 0x{env:X}."
            )),
            other => other,
        };
        Ok(self.finish(stop))
    }

    pub(super) fn initialize_windows_tls<'a>(
        &mut self,
        images: impl Iterator<Item = &'a Analysis>,
    ) -> Result<(), String> {
        const TLS_VECTOR_OFFSET: u64 = 0x58;
        const MAX_STATIC_TLS_BYTES: u64 = 1024 * 1024;
        let templates: Vec<_> = images
            .filter_map(|image| Some((image, image.layout.pe_tls_template.as_ref()?)))
            .collect();
        if templates.is_empty() {
            return Ok(());
        }
        let vector = self.alloc_heap(templates.len() as u64 * 8);
        let mut teb = self.get_reg("gs_base");
        if teb == 0 {
            teb = self.alloc_heap(TLS_VECTOR_OFFSET + 8);
            self.set_reg("gs_base", teb);
        }
        let vector_pointer = teb
            .checked_add(TLS_VECTOR_OFFSET)
            .filter(|&address| address <= u64::MAX - 7)
            .ok_or("Invalid Win64 thread environment block address.")?;
        self.seed_memory(vector_pointer, &vector.to_le_bytes());
        let mut remaining = MAX_STATIC_TLS_BYTES;
        for (slot, (image, template)) in templates.into_iter().enumerate() {
            let bytes = image
                .bytes
                .get(image.layout.slice.clone())
                .and_then(|payload| payload.get(template.initialized.clone()))
                .ok_or("Invalid Win64 static TLS template.")?;
            let initialized = bytes.len() as u64;
            let size = initialized
                .checked_add(template.zero_fill)
                .filter(|&size| size <= remaining)
                .ok_or("Windows static TLS exceeds the emulation memory limit.")?;
            remaining -= size;
            let alignment = u64::from(template.alignment);
            self.heap_cursor += self.heap_cursor.wrapping_neg() & (alignment - 1);
            let block = self.alloc_heap(size);
            self.seed_memory(block, bytes);
            let zeros = [0; 512];
            let mut offset = initialized;
            while offset < size {
                let count = (size - offset).min(zeros.len() as u64);
                self.seed_memory(block + offset, &zeros[..count as usize]);
                offset += count;
            }
            self.seed_memory(vector + slot as u64 * 8, &block.to_le_bytes());
            self.seed_memory(template.index, &(slot as u32).to_le_bytes());
        }
        Ok(())
    }

    pub(super) fn run_interprocedurally(
        &mut self,
        analysis: &Analysis,
        entry_addr: u64,
        max_call_depth: usize,
        windows: Option<&windows_seh::Runtime<'_>>,
        funclet: bool,
        escaped: Option<&mut Option<windows_seh::Exception>>,
    ) -> Result<EmuStopReason, String> {
        self.run_interprocedurally_with_posix(
            analysis,
            entry_addr,
            max_call_depth,
            windows,
            None,
            funclet,
            escaped,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub(super) fn run_interprocedurally_with_posix(
        &mut self,
        analysis: &Analysis,
        entry_addr: u64,
        max_call_depth: usize,
        windows: Option<&windows_seh::Runtime<'_>>,
        posix: Option<&posix_runtime::PosixRuntime<'_>>,
        funclet: bool,
        escaped: Option<&mut Option<windows_seh::Exception>>,
    ) -> Result<EmuStopReason, String> {
        self.run_interprocedurally_with_images(
            analysis,
            &[],
            entry_addr,
            max_call_depth,
            windows,
            posix,
            funclet,
            escaped,
        )
    }

    pub(super) fn windows_funclet_sp(&self) -> Result<u64, EmuStopReason> {
        (self.get_reg("rsp") & !15).checked_sub(40).ok_or_else(|| {
            EmuStopReason::Halted("No stack space for the Windows exception funclet.".into())
        })
    }

    pub(super) fn enter_windows_funclet(
        &mut self,
        parent: &windows_seh::Registers,
        sp: u64,
        arguments: [u64; 4],
    ) {
        parent.restore(self);
        self.set_reg("rsp", sp);
        for (register, value) in ["rcx", "rdx", "r8", "r9"].into_iter().zip(arguments) {
            self.set_reg(register, value);
        }
        self.invalidate_flags();
    }

    pub(super) fn run_windows_funclet(
        &mut self,
        runtime: &windows_seh::Runtime<'_>,
        max_call_depth: usize,
        parent: &windows_seh::Registers,
        address: u64,
        arguments: [u64; 4],
    ) -> Result<u64, EmuStopReason> {
        self.run_windows_child(runtime, max_call_depth, parent, address, arguments, false)
            .map(|(value, _)| value)
    }

    pub(super) fn run_windows_child(
        &mut self,
        runtime: &windows_seh::Runtime<'_>,
        max_call_depth: usize,
        parent: &windows_seh::Registers,
        address: u64,
        arguments: [u64; 4],
        capture_escape: bool,
    ) -> Result<(u64, Option<windows_seh::Exception>), EmuStopReason> {
        if self.windows_funclet_depth >= max_call_depth.clamp(1, 32) {
            return Err(EmuStopReason::Halted(
                "Windows runtime funclet depth limit reached.".into(),
            ));
        }
        let sp = self.windows_funclet_sp()?;
        let cpu = std::mem::take(&mut self.cpu);
        let register_high_halves = std::mem::take(&mut self.register_high_halves);
        let register_upper_lanes = std::mem::take(&mut self.register_upper_lanes);
        let temps = std::mem::take(&mut self.temps);
        let temp_high_halves = std::mem::take(&mut self.temp_high_halves);
        let temp_upper_lanes = std::mem::take(&mut self.temp_upper_lanes);
        let (entry_sp, stack_base) = (self.entry_sp, self.stack_base);
        let x86_trap_flag = std::mem::replace(&mut self.x86_trap_flag, false);
        let x86_resume_flag = std::mem::replace(&mut self.x86_resume_flag, false);
        let x86_direction_flag = std::mem::replace(&mut self.x86_direction_flag, false);
        let pending_dr6_hits = std::mem::replace(&mut self.pending_dr6_hits, 0);
        let before = self.unlifted_steps;

        self.enter_windows_funclet(parent, sp, arguments);
        for name in ["fs_base", "gs_base"] {
            if let Some(&base) = cpu.registers.get(name) {
                self.set_reg(name, base);
            }
        }
        self.windows_funclet_depth += 1;
        let mut escaped = None;
        let result = self.run_interprocedurally(
            runtime.root,
            address,
            max_call_depth,
            Some(runtime),
            true,
            capture_escape.then_some(&mut escaped),
        );
        self.windows_funclet_depth -= 1;

        self.cpu = cpu;
        self.register_high_halves = register_high_halves;
        self.register_upper_lanes = register_upper_lanes;
        self.temps = temps;
        self.temp_high_halves = temp_high_halves;
        self.temp_upper_lanes = temp_upper_lanes;
        (self.entry_sp, self.stack_base) = (entry_sp, stack_base);
        self.x86_trap_flag = x86_trap_flag;
        self.x86_resume_flag = x86_resume_flag;
        self.x86_direction_flag = x86_direction_flag;
        self.pending_dr6_hits = pending_dr6_hits;
        match result {
            Ok(_) if escaped.is_some() && before == self.unlifted_steps => Ok((0, escaped)),
            Ok(EmuStopReason::Returned(value)) if before == self.unlifted_steps => {
                Ok((value, None))
            }
            Ok(_) if before != self.unlifted_steps => Err(EmuStopReason::Halted(format!(
                "Windows exception funclet at 0x{address:X} contains unlifted instructions."
            ))),
            Ok(reason) => Err(reason),
            Err(error) => Err(EmuStopReason::Halted(format!(
                "Could not run the Windows exception funclet at 0x{address:X}. {error}"
            ))),
        }
    }

    pub fn finish(&self, stop_reason: EmuStopReason) -> EmuResult {
        let return_value = match stop_reason {
            EmuStopReason::Returned(v) => v,
            EmuStopReason::Exited(code) => u64::from(code),
            _ => self.get_reg(self.return_register_name()),
        };
        let written_ranges = self.extract_written_ranges();
        let (mut recovered_strings, mut filtered_noise_count) =
            recover_strings_from_ranges_filtered(&written_ranges, &self.exec_code_ranges);
        if self.include_stack_strings {
            let mut stack_ranges: Vec<(u64, Vec<u8>)> = Vec::new();
            for (addr, byte) in self.ram_overlay.written_addrs_in_range(self.stack_window()) {
                if let Some((start, buf)) = stack_ranges.last_mut()
                    && start.wrapping_add(buf.len() as u64) == addr
                {
                    buf.push(byte);
                } else {
                    stack_ranges.push((addr, vec![byte]));
                }
            }
            let (stack_strs, stack_filtered) =
                recover_strings_from_ranges_filtered(&stack_ranges, &[]);
            filtered_noise_count += stack_filtered;
            for (addr, s) in stack_strs {
                if s.len() >= 6 && !recovered_strings.iter().any(|(_, existing)| existing == &s) {
                    recovered_strings.push((addr, s));
                }
            }
        }
        let mut final_state = self.cpu.clone();
        if self.architecture == Architecture::Hcs12 {
            final_state.registers.insert("d".into(), self.get_reg("d"));
        }
        let mut stack_ranges: Vec<(u64, Vec<u8>)> = Vec::new();
        for (addr, byte) in self.ram_overlay.written_addrs_in_range(self.stack_window()) {
            if let Some((start, buf)) = stack_ranges.last_mut()
                && start.wrapping_add(buf.len() as u64) == addr
            {
                buf.push(byte);
            } else {
                stack_ranges.push((addr, vec![byte]));
            }
        }
        let runtime_crypto_tables = detect_runtime_crypto_tables(&written_ranges, &stack_ranges);
        EmuResult {
            stop_reason,
            final_state,
            return_value,
            steps_executed: self.step_count,
            unlifted_steps: self.unlifted_steps,
            trace: self.trace.clone(),
            exception_events: self.exception_events.clone(),
            exception_events_truncated: self.exception_events_truncated,
            written_ranges,
            stack_written_ranges: stack_ranges,
            mmio_write_log: self
                .mmio
                .as_ref()
                .map(|state| state.writes().to_vec())
                .or_else(|| self.mmio_engine.as_ref().map(|e| e.write_log.clone()))
                .unwrap_or_default(),
            recovered_strings,
            filtered_noise_count,
            runtime_crypto_tables,
            wasi_stdout: if self.wasi_stdout.is_empty() {
                None
            } else {
                Some(String::from_utf8_lossy(&self.wasi_stdout).into_owned())
            },
            wasi_exit_code: self.wasi_exit_code,
            multi_value_returns: self.wasm_multi_returns.clone(),
        }
    }
}

#[derive(Clone, Copy)]
enum LibcStubKind {
    Strlen,
    Strnlen,
    Strcmp,
    Strncmp,
    Strcasecmp,
    Strncasecmp,
    Memcmp,
    Memcpy,
    Memset,
    RtlFillMemory,
    Bzero,
    Memchr,
    Strchr,
    Strrchr,
    Strcpy,
    Strncpy,
    Strdup,
    Strpbrk,
    Strcspn,
    Strspn,
    Strstr,
    Malloc,
    Calloc,
    Realloc,
    Free,
    GetProcessHeap,
    HeapAlloc,
    HeapFree,
    ErrnoLocation,
    CtypeToupperLoc,
    CtypeTolowerLoc,
}

impl LibcStubKind {
    fn from_canonical(name: &str) -> Option<Self> {
        match name {
            "strlen" | "lstrlenA" => Some(Self::Strlen),
            "strnlen" => Some(Self::Strnlen),
            "strcmp" | "lstrcmpA" => Some(Self::Strcmp),
            "strncmp" => Some(Self::Strncmp),
            "strcasecmp" => Some(Self::Strcasecmp),
            "strncasecmp" => Some(Self::Strncasecmp),
            "memcmp" | "bcmp" => Some(Self::Memcmp),
            "memcpy" | "memmove" | "RtlCopyMemory" | "RtlMoveMemory" => Some(Self::Memcpy),
            "memset" => Some(Self::Memset),
            "RtlFillMemory" => Some(Self::RtlFillMemory),
            "bzero" | "RtlZeroMemory" => Some(Self::Bzero),
            "memchr" => Some(Self::Memchr),
            "strchr" => Some(Self::Strchr),
            "strrchr" => Some(Self::Strrchr),
            "strcpy" => Some(Self::Strcpy),
            "strncpy" => Some(Self::Strncpy),
            "strdup" => Some(Self::Strdup),
            "strpbrk" => Some(Self::Strpbrk),
            "strcspn" => Some(Self::Strcspn),
            "strspn" => Some(Self::Strspn),
            "strstr" => Some(Self::Strstr),
            "malloc" => Some(Self::Malloc),
            "calloc" => Some(Self::Calloc),
            "realloc" => Some(Self::Realloc),
            "free" => Some(Self::Free),
            "GetProcessHeap" => Some(Self::GetProcessHeap),
            "HeapAlloc" => Some(Self::HeapAlloc),
            "HeapFree" => Some(Self::HeapFree),
            "errno_location" | "_errno_location" | "__errno_location" => Some(Self::ErrnoLocation),
            "ctype_toupper_loc" | "_ctype_toupper_loc" | "__ctype_toupper_loc" => {
                Some(Self::CtypeToupperLoc)
            }
            "ctype_tolower_loc" | "_ctype_tolower_loc" | "__ctype_tolower_loc" => {
                Some(Self::CtypeTolowerLoc)
            }
            _ => None,
        }
    }
}

fn stub_strict_fault(emu: &mut ZirEmulator, ptr: u64, len: usize, fn_name: &str) -> bool {
    if ptr == 0 || (emu.strict_memory_bounds && !emu.is_strict_address_mapped(ptr, len.max(1))) {
        emu.chk_fail = Some(ChkFail {
            function: fn_name.to_owned(),
            address: emu.cpu.pc,
        });
        true
    } else {
        false
    }
}

fn eval_libc_stub(
    kind: LibcStubKind,
    emu: &mut ZirEmulator,
    arch: Architecture,
    format: &str,
) -> u64 {
    let arg = |e: &ZirEmulator, idx: usize| -> u64 {
        abi_arg_reg(arch, format, idx)
            .map(|r| e.get_reg(r))
            .unwrap_or(0)
    };
    match kind {
        LibcStubKind::Strlen | LibcStubKind::Strnlen => {
            let s_ptr = arg(emu, 0);
            let max_len = if matches!(kind, LibcStubKind::Strnlen) {
                arg(emu, 1).min(65_536)
            } else {
                65_536
            };
            if max_len > 0 && stub_strict_fault(emu, s_ptr, 1, "strlen") {
                return 0;
            }
            let mut len = 0u64;
            while len < max_len && emu.read_byte(s_ptr.wrapping_add(len)) != 0 {
                len += 1;
            }
            len
        }
        LibcStubKind::Strcmp
        | LibcStubKind::Strncmp
        | LibcStubKind::Strcasecmp
        | LibcStubKind::Strncasecmp => {
            let bounded = matches!(kind, LibcStubKind::Strncmp | LibcStubKind::Strncasecmp);
            let fold = matches!(kind, LibcStubKind::Strcasecmp | LibcStubKind::Strncasecmp);
            let p1 = arg(emu, 0);
            let p2 = arg(emu, 1);
            let n = if bounded {
                arg(emu, 2).min(65_536)
            } else {
                65_536
            };
            if n > 0
                && (stub_strict_fault(emu, p1, 1, "strcmp")
                    || stub_strict_fault(emu, p2, 1, "strcmp"))
            {
                return 0;
            }
            for i in 0..n {
                let a = emu.read_byte(p1.wrapping_add(i));
                let b = emu.read_byte(p2.wrapping_add(i));
                let (ca, cb) = if fold {
                    (a.to_ascii_lowercase(), b.to_ascii_lowercase())
                } else {
                    (a, b)
                };
                if ca != cb || a == 0 {
                    return (i64::from(ca) - i64::from(cb)) as u64;
                }
            }
            0
        }
        LibcStubKind::Memcmp => {
            let p1 = arg(emu, 0);
            let p2 = arg(emu, 1);
            let n = arg(emu, 2).min(65_536);
            if n > 0
                && (stub_strict_fault(emu, p1, n as usize, "memcmp")
                    || stub_strict_fault(emu, p2, n as usize, "memcmp"))
            {
                return 0;
            }
            for i in 0..n {
                let a = emu.read_byte(p1.wrapping_add(i));
                let b = emu.read_byte(p2.wrapping_add(i));
                if a != b {
                    return (i64::from(a) - i64::from(b)) as u64;
                }
            }
            0
        }
        LibcStubKind::Memcpy => {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
            if n > 0
                && (stub_strict_fault(emu, dst, n, "memcpy")
                    || stub_strict_fault(emu, src, n, "memcpy"))
            {
                return 0;
            }
            let buf = emu.read_memory(src, n);
            emu.write_memory(dst, &buf);
            dst
        }
        LibcStubKind::Memset | LibcStubKind::RtlFillMemory | LibcStubKind::Bzero => {
            let dst = arg(emu, 0);
            let (ch, n) = match kind {
                LibcStubKind::Memset => (
                    (arg(emu, 1) & 0xFF) as u8,
                    usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536),
                ),
                LibcStubKind::RtlFillMemory => (
                    (arg(emu, 2) & 0xFF) as u8,
                    usize::try_from(arg(emu, 1)).unwrap_or(0).min(65_536),
                ),
                _ => (0u8, usize::try_from(arg(emu, 1)).unwrap_or(0).min(65_536)),
            };
            if n > 0 && stub_strict_fault(emu, dst, n, "memset") {
                return 0;
            }
            emu.write_memory(dst, &vec![ch; n]);
            dst
        }
        LibcStubKind::Memchr => {
            let ptr = arg(emu, 0);
            let needle = (arg(emu, 1) & 0xFF) as u8;
            let n = arg(emu, 2).min(65_536);
            if n > 0 && stub_strict_fault(emu, ptr, n as usize, "memchr") {
                return 0;
            }
            for i in 0..n {
                if emu.read_byte(ptr.wrapping_add(i)) == needle {
                    return ptr.wrapping_add(i);
                }
            }
            0
        }
        LibcStubKind::Strchr | LibcStubKind::Strrchr => {
            let s = arg(emu, 0);
            let needle = (arg(emu, 1) & 0xFF) as u8;
            if stub_strict_fault(emu, s, 1, "strchr") {
                return 0;
            }
            let is_last = matches!(kind, LibcStubKind::Strrchr);
            let mut found = 0u64;
            for i in 0..65_536u64 {
                let b = emu.read_byte(s.wrapping_add(i));
                if b == needle {
                    found = s.wrapping_add(i);
                    if !is_last {
                        return found;
                    }
                }
                if b == 0 {
                    break;
                }
            }
            found
        }
        LibcStubKind::Strcpy => {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            if stub_strict_fault(emu, dst, 1, "strcpy") || stub_strict_fault(emu, src, 1, "strcpy")
            {
                return 0;
            }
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
        }
        LibcStubKind::Strncpy => {
            let dst = arg(emu, 0);
            let src = arg(emu, 1);
            let n = usize::try_from(arg(emu, 2)).unwrap_or(0).min(65_536);
            if n > 0
                && (stub_strict_fault(emu, dst, n, "strncpy")
                    || stub_strict_fault(emu, src, 1, "strncpy"))
            {
                return 0;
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
        }
        LibcStubKind::Strdup => {
            let src = arg(emu, 0);
            if stub_strict_fault(emu, src, 1, "strdup") {
                return 0;
            }
            let mut buf = Vec::new();
            for i in 0..65_536u64 {
                let b = emu.read_byte(src.wrapping_add(i));
                buf.push(b);
                if b == 0 {
                    break;
                }
            }
            let ptr = emu.alloc_heap(buf.len() as u64);
            if ptr != 0 {
                emu.write_memory(ptr, &buf);
            }
            ptr
        }
        LibcStubKind::Malloc => emu.alloc_heap(arg(emu, 0)),
        LibcStubKind::Calloc => {
            let total = arg(emu, 0).saturating_mul(arg(emu, 1)).min(65_536);
            let ptr = emu.alloc_heap(total);
            if ptr != 0 && total > 0 {
                emu.write_memory(ptr, &vec![0u8; total as usize]);
            }
            ptr
        }
        LibcStubKind::Realloc => {
            let old_ptr = arg(emu, 0);
            let new_sz = arg(emu, 1).min(65_536);
            let ptr = emu.alloc_heap(new_sz);
            if ptr != 0 && old_ptr != 0 && new_sz > 0 && emu.is_strict_address_mapped(old_ptr, 1) {
                let copy_len = usize::try_from(new_sz).unwrap_or(0).min(4096);
                let bytes = emu.read_memory(old_ptr, copy_len);
                emu.write_memory(ptr, &bytes);
            }
            ptr
        }
        LibcStubKind::Free => 0,
        LibcStubKind::GetProcessHeap => 0x0000_0000_CAFE_BEEF,
        LibcStubKind::HeapAlloc => {
            let flags = arg(emu, 1);
            let sz = arg(emu, 2).min(65_536);
            let ptr = emu.alloc_heap(sz);
            if ptr != 0 && (flags & 8) != 0 && sz > 0 {
                emu.write_memory(ptr, &vec![0u8; sz as usize]);
            }
            ptr
        }
        LibcStubKind::HeapFree => 1,
        LibcStubKind::ErrnoLocation => 0x4000_0080,
        LibcStubKind::Strpbrk | LibcStubKind::Strcspn | LibcStubKind::Strspn => {
            let s = arg(emu, 0);
            let accept = arg(emu, 1);
            if stub_strict_fault(emu, s, 1, "strspan")
                || stub_strict_fault(emu, accept, 1, "strspan")
            {
                return 0;
            }
            let mut set = [false; 256];
            for j in 0..4096u64 {
                let b = emu.read_byte(accept.wrapping_add(j));
                if b == 0 {
                    break;
                }
                set[usize::from(b)] = true;
            }
            let mut len = 0u64;
            while len < 65_536 {
                let b = emu.read_byte(s.wrapping_add(len));
                if b == 0 {
                    break;
                }
                let hit = set[usize::from(b)];
                match kind {
                    LibcStubKind::Strpbrk if hit => return s.wrapping_add(len),
                    LibcStubKind::Strcspn if hit => return len,
                    LibcStubKind::Strspn if !hit => return len,
                    _ => {}
                }
                len += 1;
            }
            if matches!(kind, LibcStubKind::Strpbrk) {
                0
            } else {
                len
            }
        }
        LibcStubKind::Strstr => {
            let hay = arg(emu, 0);
            let ndl = arg(emu, 1);
            if stub_strict_fault(emu, hay, 1, "strstr") || stub_strict_fault(emu, ndl, 1, "strstr")
            {
                return 0;
            }
            if emu.read_byte(ndl) == 0 {
                return hay;
            }
            let mut nbuf = Vec::new();
            for j in 0..1024u64 {
                let b = emu.read_byte(ndl.wrapping_add(j));
                if b == 0 {
                    break;
                }
                nbuf.push(b);
            }
            for i in 0..65_536u64 {
                let hb = emu.read_byte(hay.wrapping_add(i));
                if hb == 0 {
                    break;
                }
                if (0..nbuf.len()).all(|j| emu.read_byte(hay.wrapping_add(i + j as u64)) == nbuf[j])
                {
                    return hay.wrapping_add(i);
                }
            }
            0
        }
        LibcStubKind::CtypeToupperLoc | LibcStubKind::CtypeTolowerLoc => {
            let is_upper = matches!(kind, LibcStubKind::CtypeToupperLoc);
            let tbl_addr = if is_upper {
                0x4000_0400u64
            } else {
                0x4000_0800u64
            };
            let ptr_slot = if is_upper {
                0x4000_0090u64
            } else {
                0x4000_0098u64
            };
            let mut raw = [0u8; 256 * 4];
            for ch in 0..256u32 {
                let mapped = if is_upper && (ch as u8).is_ascii_lowercase() {
                    i32::from((ch as u8) - b'a' + b'A')
                } else if !is_upper && (ch as u8).is_ascii_uppercase() {
                    i32::from((ch as u8) - b'A' + b'a')
                } else {
                    ch as i32
                };
                raw[ch as usize * 4..ch as usize * 4 + 4].copy_from_slice(&mapped.to_le_bytes());
            }
            emu.write_memory(tbl_addr, &raw);
            emu.write_memory(ptr_slot, &tbl_addr.to_le_bytes());
            ptr_slot
        }
    }
}
