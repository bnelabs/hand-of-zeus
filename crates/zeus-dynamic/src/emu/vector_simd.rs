use super::*;

impl ZirEmulator {
    /// Executes one x86/x86-64 string instruction (`movs`/`stos`/`lods`/`scas`/`cmps`),
    /// checking read/write access on each element before mutating state.
    pub(super) fn exec_x86_string(
        &mut self,
        address: u64,
        op: zeus_ir::X86StringOp,
        repeat: zeus_ir::X86Repeat,
        elem_bytes: u8,
    ) -> StepControl {
        const MAX_STRING_ITERS: u64 = 1_000_000;
        let elem_len = usize::from(elem_bytes);
        if !matches!(elem_bytes, 1 | 2 | 4 | 8) {
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "Invalid x86 string element width {elem_bytes} at 0x{address:x}."
            )));
        }
        let (src_reg, dst_reg, cnt_reg, acc_reg, addr_mask) = match self.architecture {
            Architecture::X86_64 => ("rsi", "rdi", "rcx", "rax", u64::MAX),
            Architecture::X86 => ("esi", "edi", "ecx", "eax", u64::from(u32::MAX)),
            _ => {
                return StepControl::Stop(EmuStopReason::Halted(format!(
                    "x86 string instruction on unsupported architecture at 0x{address:x}."
                )));
            }
        };
        let repeated = repeat != zeus_ir::X86Repeat::None;
        let mut count = if repeated {
            self.get_reg(cnt_reg) & addr_mask
        } else {
            1
        };
        if repeated && count == 0 {
            return StepControl::Next;
        }
        if repeated
            && matches!(op, zeus_ir::X86StringOp::Movs | zeus_ir::X86StringOp::Stos)
            && count > MAX_STRING_ITERS
        {
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "x86 string repeat count {count} exceeded {MAX_STRING_ITERS} at 0x{address:x}."
            )));
        }
        let mut iters: u64 = 0;

        let delta: u64 = if self.x86_direction_flag {
            u64::from(elem_bytes).wrapping_neg()
        } else {
            u64::from(elem_bytes)
        };
        let mut rsi = self.get_reg(src_reg) & addr_mask;
        let mut rdi = self.get_reg(dst_reg) & addr_mask;

        let read_le = |emu: &mut Self, ptr: u64| -> Result<u64, EmuStopReason> {
            emu.check_win_access(ptr, elem_len, windows_seh::WinAccess::Read)?;
            let mut buf = [0u8; 8];
            for (i, slot) in buf[..elem_len].iter_mut().enumerate() {
                *slot = emu.read_byte(ptr.wrapping_add(i as u64));
            }
            Ok(u64::from_le_bytes(buf))
        };
        let write_le = |emu: &mut Self, ptr: u64, val: u64| -> Result<(), EmuStopReason> {
            emu.check_win_access(ptr, elem_len, windows_seh::WinAccess::Write)?;
            emu.write_memory(ptr, &val.to_le_bytes()[..elem_len]);
            Ok(())
        };

        while count > 0 {
            if repeated && iters >= MAX_STRING_ITERS {
                return StepControl::Stop(EmuStopReason::Halted(format!(
                    "x86 string repeat count {count} exceeded {MAX_STRING_ITERS} at 0x{address:x}."
                )));
            }
            iters += 1;
            match op {
                zeus_ir::X86StringOp::Movs => {
                    let value = match read_le(self, rsi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    if let Err(stop) = write_le(self, rdi, value) {
                        return StepControl::Stop(stop);
                    }
                    rsi = rsi.wrapping_add(delta) & addr_mask;
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(src_reg, rsi);
                    self.set_reg(dst_reg, rdi);
                }
                zeus_ir::X86StringOp::Stos => {
                    let value = self.get_reg(acc_reg);
                    if let Err(stop) = write_le(self, rdi, value) {
                        return StepControl::Stop(stop);
                    }
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(dst_reg, rdi);
                }
                zeus_ir::X86StringOp::Lods => {
                    let value = match read_le(self, rsi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    self.write_var(&VarNode::reg(acc_reg, u16::from(elem_bytes)), value);
                    rsi = rsi.wrapping_add(delta) & addr_mask;
                    self.set_reg(src_reg, rsi);
                }
                zeus_ir::X86StringOp::Scas => {
                    let acc = self.get_reg(acc_reg);
                    let mem = match read_le(self, rdi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    let flags = zeus_ir::x86::FlagOperation::Subtract.evaluate(
                        acc,
                        mem,
                        u16::from(elem_bytes),
                        0,
                    );
                    self.set_reg("x86_flags", flags);
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(dst_reg, rdi);
                }
                zeus_ir::X86StringOp::Cmps => {
                    let lhs = match read_le(self, rsi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    let rhs = match read_le(self, rdi) {
                        Ok(v) => v,
                        Err(stop) => return StepControl::Stop(stop),
                    };
                    let flags = zeus_ir::x86::FlagOperation::Subtract.evaluate(
                        lhs,
                        rhs,
                        u16::from(elem_bytes),
                        0,
                    );
                    self.set_reg("x86_flags", flags);
                    rsi = rsi.wrapping_add(delta) & addr_mask;
                    rdi = rdi.wrapping_add(delta) & addr_mask;
                    self.set_reg(src_reg, rsi);
                    self.set_reg(dst_reg, rdi);
                }
            }
            count -= 1;
            if repeated {
                self.set_reg(cnt_reg, count);
                if matches!(op, zeus_ir::X86StringOp::Scas | zeus_ir::X86StringOp::Cmps) {
                    let zf = zeus_ir::x86::Condition::Equal
                        .evaluate(self.get_reg("x86_flags"))
                        .unwrap_or(false);
                    match repeat {
                        zeus_ir::X86Repeat::Rep | zeus_ir::X86Repeat::Repe if !zf => break,
                        zeus_ir::X86Repeat::Repne if zf => break,
                        _ => {}
                    }
                }
            }
        }
        StepControl::Next
    }

    pub(super) fn exec_vector(&mut self, insn: &ZirInsn) -> Option<StepControl> {
        if insn
            .inputs
            .iter()
            .chain(insn.output.iter())
            .any(|node| node.size > 64)
        {
            return None;
        }
        let aligned = insn.note.as_deref() == Some("aligned_vector");
        let alignment_fault = || {
            StepControl::Stop(EmuStopReason::Halted(format!(
                "Misaligned vector memory operand at 0x{:X}.",
                insn.address
            )))
        };

        let read_lane = |arr: &[u64; 8], lane: usize, bytes: u8| -> u64 {
            let bit_off = lane * usize::from(bytes) * 8;
            let word = bit_off / 64;
            let shift = bit_off % 64;
            let mask = if bytes == 8 {
                u64::MAX
            } else {
                (1u64 << (u32::from(bytes) * 8)) - 1
            };
            (arr[word] >> shift) & mask
        };
        let write_lane = |arr: &mut [u64; 8], lane: usize, bytes: u8, val: u64| {
            let bit_off = lane * usize::from(bytes) * 8;
            let word = bit_off / 64;
            let shift = bit_off % 64;
            let mask = if bytes == 8 {
                u64::MAX
            } else {
                (1u64 << (u32::from(bytes) * 8)) - 1
            };
            arr[word] = (arr[word] & !(mask << shift)) | ((val & mask) << shift);
        };

        if insn.op == Op::Store {
            let address = self.resolve_address(insn.inputs.first()?);
            let raw_size = insn.inputs.get(1)?.size;
            if !matches!(raw_size, 16 | 32 | 64) {
                return None;
            }
            let size = self.sve_active_bytes(raw_size);
            if let Err(stop) =
                self.check_win_access(address, usize::from(size), windows_seh::WinAccess::Write)
            {
                return Some(StepControl::Stop(stop));
            }
            if aligned && !address.is_multiple_of(u64::from(size)) {
                return Some(alignment_fault());
            }
            let words = match self.try_read_vec512(&insn.inputs[1]) {
                Ok(value) => value,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            self.write_words_vec(address, usize::from(size), &words);
            return Some(StepControl::Next);
        }

        if let Op::Vector(VectorOp::MaskedStore { bytes }) = insn.op {
            if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 3 {
                return None;
            }
            let mask = match self.try_read_var(&insn.inputs[0]) {
                Ok(m) => m,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let address = self.resolve_address(&insn.inputs[1]);
            let vec_size = self.sve_active_bytes(insn.inputs[2].size);
            let val = match self.try_read_vec512(&insn.inputs[2]) {
                Ok(v) => v,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
            for lane in 0..lanes {
                if (mask >> lane) & 1 != 0 {
                    let lane_addr = address.wrapping_add((lane * usize::from(bytes)) as u64);
                    if let Err(stop) = self.check_win_access(
                        lane_addr,
                        usize::from(bytes),
                        windows_seh::WinAccess::Write,
                    ) {
                        return Some(StepControl::Stop(stop));
                    }
                    self.write_int(lane_addr, read_lane(&val, lane, bytes), u16::from(bytes));
                }
            }
            return Some(StepControl::Next);
        }

        if let Op::Vector(VectorOp::CompressStore { bytes }) = insn.op {
            if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 3 {
                return None;
            }
            let mask = match self.try_read_var(&insn.inputs[0]) {
                Ok(m) => m,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let address = self.resolve_address(&insn.inputs[1]);
            let vec_size = self.sve_active_bytes(insn.inputs[2].size);
            let val = match self.try_read_vec512(&insn.inputs[2]) {
                Ok(v) => v,
                Err(stop) => return Some(StepControl::Stop(stop)),
            };
            let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
            let mut dst_lane = 0usize;
            for lane in 0..lanes {
                if (mask >> lane) & 1 != 0 {
                    let lane_addr = address.wrapping_add((dst_lane * usize::from(bytes)) as u64);
                    if let Err(stop) = self.check_win_access(
                        lane_addr,
                        usize::from(bytes),
                        windows_seh::WinAccess::Write,
                    ) {
                        return Some(StepControl::Stop(stop));
                    }
                    self.write_int(lane_addr, read_lane(&val, lane, bytes), u16::from(bytes));
                    dst_lane += 1;
                }
            }
            return Some(StepControl::Next);
        }

        let output = insn.output.as_ref()?;
        let out_words: [u64; 8] = match insn.op {
            Op::Load if matches!(output.size, 16 | 32 | 64) => {
                let address = self.resolve_address(insn.inputs.first()?);
                let size = self.sve_active_bytes(output.size);
                if let Err(stop) =
                    self.check_win_access(address, usize::from(size), windows_seh::WinAccess::Read)
                {
                    return Some(StepControl::Stop(stop));
                }
                if aligned && !address.is_multiple_of(u64::from(size)) {
                    return Some(alignment_fault());
                }
                self.read_data_words_vec(address, usize::from(size))
            }
            Op::Copy | Op::ZExt | Op::Trunc => match self.try_read_vec512(insn.inputs.first()?) {
                Ok(v) => v,
                Err(stop) => return Some(StepControl::Stop(stop)),
            },
            Op::InsertBits => {
                if insn.inputs.len() < 3 || insn.inputs[1].size > 8 {
                    return None;
                }
                let mut words = match self.try_read_vec512(&insn.inputs[0]) {
                    Ok(v) => v,
                    Err(stop) => return Some(StepControl::Stop(stop)),
                };
                let val = match self.try_read_var(&insn.inputs[1]) {
                    Ok(v) => v,
                    Err(stop) => return Some(StepControl::Stop(stop)),
                };
                let slice_bytes = insn.inputs[1].size;
                let bit_off = insn.inputs[2].offset as usize;
                let word_idx = bit_off / 64;
                if word_idx >= words.len() {
                    return None;
                }
                let shift = bit_off % 64;
                let mask = mask_size(u64::MAX, slice_bytes);
                words[word_idx] = (words[word_idx] & !(mask << shift)) | ((val & mask) << shift);
                words
            }
            Op::Vector(VectorOp::MaskedLoad {
                bytes,
                zeroing,
                signed_ext,
            }) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 2 {
                    return None;
                }
                let mask = match self.try_read_var(&insn.inputs[0]) {
                    Ok(m) => m,
                    Err(stop) => return Some(StepControl::Stop(stop)),
                };
                let address = self.resolve_address(&insn.inputs[1]);
                let vec_size = self.sve_active_bytes(output.size);
                let mut words = if zeroing || insn.inputs.len() < 3 {
                    [0u64; 8]
                } else {
                    match self.try_read_vec512(&insn.inputs[2]) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    }
                };
                let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
                for lane in 0..lanes {
                    if (mask >> lane) & 1 != 0 {
                        let lane_addr = address.wrapping_add((lane * usize::from(bytes)) as u64);
                        if let Err(stop) = self.check_win_access(
                            lane_addr,
                            usize::from(bytes),
                            windows_seh::WinAccess::Read,
                        ) {
                            return Some(StepControl::Stop(stop));
                        }
                        let raw = self.read_int(lane_addr, u16::from(bytes));
                        let val = if signed_ext {
                            match bytes {
                                1 => (raw as i8) as i64 as u64,
                                2 => (raw as i16) as i64 as u64,
                                4 => (raw as i32) as i64 as u64,
                                _ => raw,
                            }
                        } else {
                            raw
                        };
                        write_lane(&mut words, lane, bytes, val);
                    } else if zeroing {
                        write_lane(&mut words, lane, bytes, 0);
                    }
                }
                words
            }
            Op::Vector(VectorOp::ExpandLoad { bytes, zeroing }) => {
                if !matches!(bytes, 1 | 2 | 4 | 8) || insn.inputs.len() < 2 {
                    return None;
                }
                let mask = match self.try_read_var(&insn.inputs[0]) {
                    Ok(m) => m,
                    Err(stop) => return Some(StepControl::Stop(stop)),
                };
                let address = self.resolve_address(&insn.inputs[1]);
                let vec_size = self.sve_active_bytes(output.size);
                let mut words = if zeroing || insn.inputs.len() < 3 {
                    [0u64; 8]
                } else {
                    match self.try_read_vec512(&insn.inputs[2]) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    }
                };
                let lanes = (usize::from(vec_size) / usize::from(bytes)).min(64);
                let mut src_lane = 0usize;
                for lane in 0..lanes {
                    if (mask >> lane) & 1 != 0 {
                        let lane_addr =
                            address.wrapping_add((src_lane * usize::from(bytes)) as u64);
                        if let Err(stop) = self.check_win_access(
                            lane_addr,
                            usize::from(bytes),
                            windows_seh::WinAccess::Read,
                        ) {
                            return Some(StepControl::Stop(stop));
                        }
                        let raw = self.read_int(lane_addr, u16::from(bytes));
                        write_lane(&mut words, lane, bytes, raw);
                        src_lane += 1;
                    } else if zeroing {
                        write_lane(&mut words, lane, bytes, 0);
                    }
                }
                words
            }
            Op::Vector(VectorOp::SveCnt {
                bytes,
                pattern,
                mul,
            }) => {
                let max_lanes = usize::from(self.sve_vl_bytes) / usize::from(bytes.max(1));
                let count = sve_pattern_count(pattern, max_lanes) * usize::from(mul);
                [count as u64, 0, 0, 0, 0, 0, 0, 0]
            }
            Op::Vector(operation) => {
                let a = match insn.inputs.first() {
                    Some(node) => match self.try_read_vec512(node) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    },
                    None => [0u64; 8],
                };
                let b = match insn.inputs.get(1) {
                    Some(node) => match self.try_read_vec512(node) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    },
                    None => [0u64; 8],
                };
                let c = match insn.inputs.get(2) {
                    Some(node) => match self.try_read_vec512(node) {
                        Ok(v) => v,
                        Err(stop) => return Some(StepControl::Stop(stop)),
                    },
                    None => [0u64; 8],
                };
                let eval_size = match operation {
                    VectorOp::PredicateTrue { .. } | VectorOp::WhileLt { .. } => {
                        if self.architecture == Architecture::Arm64 {
                            self.sve_vl_bytes
                        } else {
                            output.size.max(16)
                        }
                    }
                    VectorOp::MaskCmpInt { .. }
                    | VectorOp::MaskCmpFloat { .. }
                    | VectorOp::Extract { .. }
                    | VectorOp::MoveMask(_) => {
                        self.sve_active_bytes(insn.inputs.first().map_or(16, |n| n.size))
                    }
                    VectorOp::ReduceAdd { .. } | VectorOp::ReduceFAdd { .. } => {
                        self.sve_active_bytes(insn.inputs.get(1).map_or(16, |n| n.size))
                    }
                    VectorOp::MaskAnd
                    | VectorOp::MaskOr
                    | VectorOp::MaskAndNot
                    | VectorOp::MaskXor
                    | VectorOp::MaskNot
                    | VectorOp::MaskShiftLeft(_)
                    | VectorOp::MaskShiftRight(_) => 8,
                    _ => self.sve_active_bytes(output.size),
                };
                let evaluated = operation.evaluate_wide(&a, &b, &c, eval_size)?;
                if let Err(stop) = self.try_write_vec512(output, evaluated) {
                    return Some(StepControl::Stop(stop));
                }
                if insn.note.as_deref() == Some("sve_flags") {
                    let elem_bytes = match operation {
                        VectorOp::WhileLt { bytes, .. } => bytes,
                        _ => 1,
                    };
                    self.update_sve_nzcv(evaluated[0], self.sve_vl_bytes, elem_bytes);
                }
                return Some(StepControl::Next);
            }
            _ => return None,
        };

        if let Err(stop) = self.try_write_vec512(output, out_words) {
            return Some(StepControl::Stop(stop));
        }
        Some(StepControl::Next)
    }

    pub(super) fn ppc_spr_name(raw_spr: u64) -> String {
        let num = ((raw_spr & 0x1F) << 5) | ((raw_spr >> 5) & 0x1F);
        match num {
            1 => "xer".to_owned(),
            8 => "lr".to_owned(),
            9 => "ctr".to_owned(),
            22 => "dec".to_owned(),
            26 => "srr0".to_owned(),
            27 => "srr1".to_owned(),
            63 => "ivpr".to_owned(),
            268 => "tbl".to_owned(),
            269 => "tbu".to_owned(),
            272 => "sprg0".to_owned(),
            273 => "sprg1".to_owned(),
            274 => "sprg2".to_owned(),
            275 => "sprg3".to_owned(),
            1008 => "hid0".to_owned(),
            _ => format!("spr_{num}"),
        }
    }

    pub(super) fn vec128_to_bytes(endian: Endian, words: [u64; 8]) -> [u8; 16] {
        let mut out = [0u8; 16];
        match endian {
            Endian::Little => {
                out[0..8].copy_from_slice(&words[0].to_le_bytes());
                out[8..16].copy_from_slice(&words[1].to_le_bytes());
            }
            Endian::Big => {
                out[0..8].copy_from_slice(&words[0].to_be_bytes());
                out[8..16].copy_from_slice(&words[1].to_be_bytes());
            }
        }
        out
    }

    pub(super) fn bytes_to_vec128(endian: Endian, bytes: [u8; 16]) -> [u64; 8] {
        let mut out = [0u64; 8];
        let lo: [u8; 8] = bytes[0..8].try_into().expect("8 bytes");
        let hi: [u8; 8] = bytes[8..16].try_into().expect("8 bytes");
        match endian {
            Endian::Little => {
                out[0] = u64::from_le_bytes(lo);
                out[1] = u64::from_le_bytes(hi);
            }
            Endian::Big => {
                out[0] = u64::from_be_bytes(lo);
                out[1] = u64::from_be_bytes(hi);
            }
        }
        out
    }

    pub(super) fn rvv_vec_node(node: &VarNode) -> VarNode {
        let mut wide = node.clone();
        if wide.space == Space::Register {
            wide.size = 64;
        }
        wide
    }

    pub(super) fn rv_vlen_bytes(&self) -> usize {
        usize::from(self.sve_vl_bytes.clamp(16, 64))
    }

    pub(super) fn rv_active_elems(&self, sew_bytes: usize) -> usize {
        let sew = sew_bytes.max(1);
        let vlen = self.rv_vlen_bytes();
        let vlmax = ((vlen * usize::from(self.rv_lmul_x8)) / (sew * 8)).max(1);
        self.rv_vl
            .map_or(vlmax, |v| usize::try_from(v).unwrap_or(vlmax))
            .min(vlmax)
    }

    pub(super) fn rv_reg_index(node: &VarNode) -> Option<usize> {
        let name = node.name.as_deref()?;
        if node.space != Space::Register || !name.starts_with('v') {
            return None;
        }
        name[1..].parse::<usize>().ok().filter(|&n| n < 32)
    }

    pub(super) fn rv_read_group(
        &mut self,
        node: &VarNode,
        total_bytes: usize,
    ) -> Result<Vec<u8>, EmuStopReason> {
        let vlen = self.rv_vlen_bytes();
        let bytes_needed = total_bytes.max(vlen);
        if let Some(base) = Self::rv_reg_index(node) {
            let nregs = bytes_needed.div_ceil(vlen).min(8);
            let mut out = Vec::with_capacity(nregs * vlen);
            for k in 0..nregs {
                let r = VarNode::reg(format!("v{}", (base + k) % 32), 64);
                let words = self.try_read_vec512(&r)?;
                for w in words {
                    out.extend_from_slice(&w.to_le_bytes());
                }
                // trim from 64 down to vlen per architectural register
                let keep = out.len() - (64 - vlen);
                out.truncate(keep);
            }
            return Ok(out);
        }
        let words = self.try_read_vec512(&Self::rvv_vec_node(node))?;
        let mut out = Vec::with_capacity(64);
        for w in words {
            out.extend_from_slice(&w.to_le_bytes());
        }
        Ok(out)
    }

    pub(super) fn rv_write_group(
        &mut self,
        node: &VarNode,
        data: &[u8],
    ) -> Result<(), EmuStopReason> {
        let vlen = self.rv_vlen_bytes();
        if let Some(base) = Self::rv_reg_index(node) {
            let nregs = data.len().max(1).div_ceil(vlen).min(8);
            for k in 0..nregs {
                let r = VarNode::reg(format!("v{}", (base + k) % 32), 64);
                let mut words = self.try_read_vec512(&r).unwrap_or([0u64; 8]);
                let start = k * vlen;
                let end = (start + vlen).min(data.len());
                let slice = if start < data.len() {
                    &data[start..end]
                } else {
                    &[]
                };
                for (i, &b) in slice.iter().enumerate() {
                    let wi = i / 8;
                    let shift = (i % 8) * 8;
                    words[wi] = (words[wi] & !(0xFFu64 << shift)) | (u64::from(b) << shift);
                }
                self.try_write_vec512(&r, words)?;
            }
            return Ok(());
        }
        let mut words = [0u64; 8];
        for (i, &b) in data.iter().take(64).enumerate() {
            let wi = i / 8;
            let shift = (i % 8) * 8;
            words[wi] |= u64::from(b) << shift;
        }
        self.try_write_vec512(&Self::rvv_vec_node(node), words)
    }

    pub(super) fn rv_csr_name(csr: u64) -> String {
        match csr {
            0x300 => "mstatus".to_owned(),
            0x301 => "misa".to_owned(),
            0x304 => "mie".to_owned(),
            0x305 => "mtvec".to_owned(),
            0x340 => "mscratch".to_owned(),
            0x341 => "mepc".to_owned(),
            0x342 => "mcause".to_owned(),
            0x343 => "mtval".to_owned(),
            0xC00 => "cycle".to_owned(),
            0xC01 => "time".to_owned(),
            0xC02 => "instret".to_owned(),
            0xC20 => "vl".to_owned(),
            0xC21 => "vtype".to_owned(),
            0xC22 => "vlenb".to_owned(),
            _ => format!("csr_{csr}"),
        }
    }

    pub(super) fn wasm_mem_ensure(&mut self, mem_idx: u32) -> &mut Vec<u8> {
        let min_bytes = self
            .wasm_module
            .as_ref()
            .and_then(|m| m.memories.get(mem_idx as usize))
            .map_or(65_536usize, |mem| {
                usize::try_from(mem.min_pages)
                    .unwrap_or(1)
                    .saturating_mul(65_536)
            })
            .clamp(65_536, 16 * 1024 * 1024);
        self.wasm_extra_memories
            .entry(mem_idx)
            .or_insert_with(|| vec![0u8; min_bytes])
    }

    pub(super) fn wasm_read_bytes(
        &mut self,
        mem_idx: u32,
        addr: u64,
        len: usize,
    ) -> Result<Vec<u8>, EmuStopReason> {
        if mem_idx == 0 {
            self.wasm_check_bounds(addr, len)?;
            Ok(self.read_memory(addr, len))
        } else {
            let mem = self.wasm_mem_ensure(mem_idx);
            let start = usize::try_from(addr).ok();
            let end = start.and_then(|s| s.checked_add(len));
            if let (Some(s), Some(e)) = (start, end)
                && e <= mem.len()
            {
                Ok(mem[s..e].to_vec())
            } else {
                Err(EmuStopReason::Halted(format!(
                    "wasm trap: out of bounds memory {mem_idx} access at 0x{addr:X}"
                )))
            }
        }
    }

    pub(super) fn wasm_write_bytes(
        &mut self,
        mem_idx: u32,
        addr: u64,
        bytes: &[u8],
    ) -> Result<(), EmuStopReason> {
        if mem_idx == 0 {
            self.wasm_check_bounds(addr, bytes.len())?;
            self.write_memory(addr, bytes);
            Ok(())
        } else {
            let mem = self.wasm_mem_ensure(mem_idx);
            let start = usize::try_from(addr).ok();
            let end = start.and_then(|s| s.checked_add(bytes.len()));
            if let (Some(s), Some(e)) = (start, end)
                && e <= mem.len()
            {
                mem[s..e].copy_from_slice(bytes);
                Ok(())
            } else {
                Err(EmuStopReason::Halted(format!(
                    "wasm trap: out of bounds memory {mem_idx} write at 0x{addr:X}"
                )))
            }
        }
    }

    pub(super) fn wasm_read_v128(&mut self, node: &VarNode) -> Result<[u8; 16], EmuStopReason> {
        let mut wide = node.clone();
        if wide.space != Space::Constant {
            wide.size = 16;
        }
        let words = self.try_read_vec512(&wide)?;
        Ok(Self::vec128_to_bytes(Endian::Little, words))
    }

    pub(super) fn wasm_write_v128(
        &mut self,
        node: &VarNode,
        bytes: [u8; 16],
    ) -> Result<(), EmuStopReason> {
        let words = Self::bytes_to_vec128(Endian::Little, bytes);
        self.try_write_vec512(node, words)
    }

    pub(super) fn exec_wasm_simd_callother(
        &mut self,
        insn: &ZirInsn,
        op_name: &str,
    ) -> StepControl {
        let read_s = |emu: &mut Self, idx: usize| -> Result<u64, EmuStopReason> {
            match insn.inputs.get(idx) {
                Some(v) => emu.try_read_var(v),
                None => Ok(0),
            }
        };
        let read_v = |emu: &mut Self, idx: usize| -> Result<[u8; 16], EmuStopReason> {
            match insn.inputs.get(idx) {
                Some(v) => emu.wasm_read_v128(v),
                None => Ok([0u8; 16]),
            }
        };
        let write_s = |emu: &mut Self, val: u64| -> StepControl {
            if let Some(out) = &insn.output
                && let Err(stop) = emu.try_write_var(out, val)
            {
                return StepControl::Stop(stop);
            }
            StepControl::Next
        };
        let write_v = |emu: &mut Self, bytes: [u8; 16]| -> StepControl {
            if let Some(out) = &insn.output
                && let Err(stop) = emu.wasm_write_v128(out, bytes)
            {
                return StepControl::Stop(stop);
            }
            StepControl::Next
        };
        let u16_at = |b: &[u8; 16], i: usize| u16::from_le_bytes([b[i * 2], b[i * 2 + 1]]);
        let put_u16 = |b: &mut [u8; 16], i: usize, v: u16| {
            b[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes())
        };
        let u32_at =
            |b: &[u8; 16], i: usize| u32::from_le_bytes(b[i * 4..i * 4 + 4].try_into().expect("4"));
        let put_u32 = |b: &mut [u8; 16], i: usize, v: u32| {
            b[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes())
        };
        let u64_at =
            |b: &[u8; 16], i: usize| u64::from_le_bytes(b[i * 8..i * 8 + 8].try_into().expect("8"));
        let put_u64 = |b: &mut [u8; 16], i: usize, v: u64| {
            b[i * 8..i * 8 + 8].copy_from_slice(&v.to_le_bytes())
        };
        let f32_min = |a: f32, b: f32| -> f32 {
            if a.is_nan() || b.is_nan() {
                f32::NAN
            } else if a == 0.0 && b == 0.0 && (a.is_sign_negative() || b.is_sign_negative()) {
                -0.0
            } else {
                a.min(b)
            }
        };
        let f32_max = |a: f32, b: f32| -> f32 {
            if a.is_nan() || b.is_nan() {
                f32::NAN
            } else if a == 0.0 && b == 0.0 && (!a.is_sign_negative() || !b.is_sign_negative()) {
                0.0
            } else {
                a.max(b)
            }
        };
        let f64_min = |a: f64, b: f64| -> f64 {
            if a.is_nan() || b.is_nan() {
                f64::NAN
            } else if a == 0.0 && b == 0.0 && (a.is_sign_negative() || b.is_sign_negative()) {
                -0.0
            } else {
                a.min(b)
            }
        };
        let f64_max = |a: f64, b: f64| -> f64 {
            if a.is_nan() || b.is_nan() {
                f64::NAN
            } else if a == 0.0 && b == 0.0 && (!a.is_sign_negative() || !b.is_sign_negative()) {
                0.0
            } else {
                a.max(b)
            }
        };

        macro_rules! tri {
            ($e:expr) => {
                match $e {
                    Ok(v) => v,
                    Err(stop) => return StepControl::Stop(stop),
                }
            };
        }

        match op_name {
            "wasm_v128_const" => {
                let lo = tri!(read_s(self, 0));
                let hi = tri!(read_s(self, 1));
                let mut out = [0u8; 16];
                out[0..8].copy_from_slice(&lo.to_le_bytes());
                out[8..16].copy_from_slice(&hi.to_le_bytes());
                write_v(self, out)
            }
            "wasm_v128_select" => {
                let c = tri!(read_s(self, 0)) != 0;
                let v1 = tri!(read_v(self, 1));
                let v2 = tri!(read_v(self, 2));
                write_v(self, if c { v1 } else { v2 })
            }
            "wasm_v128_load" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let off = tri!(read_s(self, 1));
                let mem = tri!(read_s(self, 2)) as u32;
                let raw = tri!(self.wasm_read_bytes(mem, base.wrapping_add(off), 16));
                write_v(self, raw.try_into().expect("16"))
            }
            "wasm_v128_store" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let val = tri!(read_v(self, 1));
                let off = tri!(read_s(self, 2));
                let mem = tri!(read_s(self, 3)) as u32;
                tri!(self.wasm_write_bytes(mem, base.wrapping_add(off), &val));
                StepControl::Next
            }
            "wasm_v128_load8x8_s"
            | "wasm_v128_load8x8_u"
            | "wasm_v128_load16x4_s"
            | "wasm_v128_load16x4_u"
            | "wasm_v128_load32x2_s"
            | "wasm_v128_load32x2_u"
            | "wasm_v128_load8_splat"
            | "wasm_v128_load16_splat"
            | "wasm_v128_load32_splat"
            | "wasm_v128_load64_splat"
            | "wasm_v128_load32_zero"
            | "wasm_v128_load64_zero" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let off = tri!(read_s(self, 1));
                let mem = tri!(read_s(self, 2)) as u32;
                let nbytes = match op_name {
                    "wasm_v128_load8_splat" => 1,
                    "wasm_v128_load16_splat" => 2,
                    "wasm_v128_load32_splat" | "wasm_v128_load32_zero" => 4,
                    _ => 8,
                };
                let raw = tri!(self.wasm_read_bytes(mem, base.wrapping_add(off), nbytes));
                let mut out = [0u8; 16];
                match op_name {
                    "wasm_v128_load8x8_s" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, raw[i] as i8 as i16 as u16))
                    }
                    "wasm_v128_load8x8_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(raw[i])))
                    }
                    "wasm_v128_load16x4_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]]) as i16 as i32 as u32,
                        )
                    }),
                    "wasm_v128_load16x4_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16::from_le_bytes([raw[i * 2], raw[i * 2 + 1]])),
                        )
                    }),
                    "wasm_v128_load32x2_s" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u32::from_le_bytes(raw[i * 4..i * 4 + 4].try_into().expect("4")) as i32
                                as i64 as u64,
                        )
                    }),
                    "wasm_v128_load32x2_u" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u64::from(u32::from_le_bytes(
                                raw[i * 4..i * 4 + 4].try_into().expect("4"),
                            )),
                        )
                    }),
                    "wasm_v128_load8_splat" => out.fill(raw[0]),
                    "wasm_v128_load16_splat" => out
                        .as_chunks_mut::<2>()
                        .0
                        .iter_mut()
                        .for_each(|c| c.copy_from_slice(&raw)),
                    "wasm_v128_load32_splat" => out
                        .as_chunks_mut::<4>()
                        .0
                        .iter_mut()
                        .for_each(|c| c.copy_from_slice(&raw)),
                    "wasm_v128_load64_splat" => out
                        .as_chunks_mut::<8>()
                        .0
                        .iter_mut()
                        .for_each(|c| c.copy_from_slice(&raw)),
                    _ => out[..nbytes].copy_from_slice(&raw),
                }
                write_v(self, out)
            }
            "wasm_v128_load8_lane"
            | "wasm_v128_load16_lane"
            | "wasm_v128_load32_lane"
            | "wasm_v128_load64_lane" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let mut out = tri!(read_v(self, 1));
                let off = tri!(read_s(self, 2));
                let lane = tri!(read_s(self, 3)) as usize;
                let mem = tri!(read_s(self, 4)) as u32;
                let w = match op_name {
                    "wasm_v128_load8_lane" => 1,
                    "wasm_v128_load16_lane" => 2,
                    "wasm_v128_load32_lane" => 4,
                    _ => 8,
                };
                let raw = tri!(self.wasm_read_bytes(mem, base.wrapping_add(off), w));
                let dst = (lane % (16 / w)) * w;
                out[dst..dst + w].copy_from_slice(&raw);
                write_v(self, out)
            }
            "wasm_v128_store8_lane"
            | "wasm_v128_store16_lane"
            | "wasm_v128_store32_lane"
            | "wasm_v128_store64_lane" => {
                let base = tri!(read_s(self, 0)) as u32 as u64;
                let vec_in = tri!(read_v(self, 1));
                let off = tri!(read_s(self, 2));
                let lane = tri!(read_s(self, 3)) as usize;
                let mem = tri!(read_s(self, 4)) as u32;
                let w = match op_name {
                    "wasm_v128_store8_lane" => 1,
                    "wasm_v128_store16_lane" => 2,
                    "wasm_v128_store32_lane" => 4,
                    _ => 8,
                };
                let src = (lane % (16 / w)) * w;
                tri!(self.wasm_write_bytes(mem, base.wrapping_add(off), &vec_in[src..src + w]));
                StepControl::Next
            }
            "wasm_i8x16_shuffle" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let lo = tri!(read_s(self, 2)).to_le_bytes();
                let hi = tri!(read_s(self, 3)).to_le_bytes();
                let mut cat = [0u8; 32];
                cat[0..16].copy_from_slice(&a);
                cat[16..32].copy_from_slice(&b);
                let mut out = [0u8; 16];
                for i in 0..8 {
                    out[i] = cat[(lo[i] & 0x1F) as usize];
                    out[8 + i] = cat[(hi[i] & 0x1F) as usize];
                }
                write_v(self, out)
            }
            "wasm_i8x16_swizzle" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = a.get(usize::from(b[i])).copied().unwrap_or(0);
                }
                write_v(self, out)
            }
            "wasm_i8x16_splat" | "wasm_i16x8_splat" | "wasm_i32x4_splat" | "wasm_f32x4_splat"
            | "wasm_i64x2_splat" | "wasm_f64x2_splat" => {
                let v = tri!(read_s(self, 0));
                let mut out = [0u8; 16];
                match op_name {
                    "wasm_i8x16_splat" => out.fill(v as u8),
                    "wasm_i16x8_splat" => (0..8).for_each(|i| put_u16(&mut out, i, v as u16)),
                    "wasm_i32x4_splat" | "wasm_f32x4_splat" => {
                        (0..4).for_each(|i| put_u32(&mut out, i, v as u32))
                    }
                    _ => (0..2).for_each(|i| put_u64(&mut out, i, v)),
                }
                write_v(self, out)
            }
            "wasm_i8x16_extract_lane_s"
            | "wasm_i8x16_extract_lane_u"
            | "wasm_i16x8_extract_lane_s"
            | "wasm_i16x8_extract_lane_u"
            | "wasm_i32x4_extract_lane"
            | "wasm_f32x4_extract_lane"
            | "wasm_i64x2_extract_lane"
            | "wasm_f64x2_extract_lane" => {
                let a = tri!(read_v(self, 0));
                let lane = tri!(read_s(self, 1)) as usize;
                let res = match op_name {
                    "wasm_i8x16_extract_lane_s" => u64::from((a[lane & 15] as i8 as i32) as u32),
                    "wasm_i8x16_extract_lane_u" => u64::from(a[lane & 15]),
                    "wasm_i16x8_extract_lane_s" => {
                        u64::from((u16_at(&a, lane & 7) as i16 as i32) as u32)
                    }
                    "wasm_i16x8_extract_lane_u" => u64::from(u16_at(&a, lane & 7)),
                    "wasm_i32x4_extract_lane" | "wasm_f32x4_extract_lane" => {
                        u64::from(u32_at(&a, lane & 3))
                    }
                    _ => u64_at(&a, lane & 1),
                };
                write_s(self, res)
            }
            "wasm_i8x16_replace_lane"
            | "wasm_i16x8_replace_lane"
            | "wasm_i32x4_replace_lane"
            | "wasm_f32x4_replace_lane"
            | "wasm_i64x2_replace_lane"
            | "wasm_f64x2_replace_lane" => {
                let mut a = tri!(read_v(self, 0));
                let v = tri!(read_s(self, 1));
                let lane = tri!(read_s(self, 2)) as usize;
                match op_name {
                    "wasm_i8x16_replace_lane" => a[lane & 15] = v as u8,
                    "wasm_i16x8_replace_lane" => put_u16(&mut a, lane & 7, v as u16),
                    "wasm_i32x4_replace_lane" | "wasm_f32x4_replace_lane" => {
                        put_u32(&mut a, lane & 3, v as u32)
                    }
                    _ => put_u64(&mut a, lane & 1, v),
                }
                write_v(self, a)
            }
            "wasm_v128_not" => {
                let mut a = tri!(read_v(self, 0));
                a.iter_mut().for_each(|x| *x = !*x);
                write_v(self, a)
            }
            "wasm_v128_and" | "wasm_v128_andnot" | "wasm_v128_or" | "wasm_v128_xor" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = match op_name {
                        "wasm_v128_and" => a[i] & b[i],
                        "wasm_v128_andnot" => a[i] & !b[i],
                        "wasm_v128_or" => a[i] | b[i],
                        _ => a[i] ^ b[i],
                    };
                }
                write_v(self, out)
            }
            "wasm_v128_bitselect" => {
                let a = tri!(read_v(self, 0));
                let b = tri!(read_v(self, 1));
                let c = tri!(read_v(self, 2));
                let mut out = [0u8; 16];
                for i in 0..16 {
                    out[i] = (a[i] & c[i]) | (b[i] & !c[i]);
                }
                write_v(self, out)
            }
            "wasm_v128_any_true"
            | "wasm_i8x16_all_true"
            | "wasm_i16x8_all_true"
            | "wasm_i32x4_all_true"
            | "wasm_i64x2_all_true"
            | "wasm_i8x16_bitmask"
            | "wasm_i16x8_bitmask"
            | "wasm_i32x4_bitmask"
            | "wasm_i64x2_bitmask" => {
                let a = tri!(read_v(self, 0));
                let r: u32 = match op_name {
                    "wasm_v128_any_true" => u32::from(a.iter().any(|&b| b != 0)),
                    "wasm_i8x16_all_true" => u32::from(a.iter().all(|&b| b != 0)),
                    "wasm_i16x8_all_true" => u32::from((0..8).all(|i| u16_at(&a, i) != 0)),
                    "wasm_i32x4_all_true" => u32::from((0..4).all(|i| u32_at(&a, i) != 0)),
                    "wasm_i64x2_all_true" => u32::from((0..2).all(|i| u64_at(&a, i) != 0)),
                    "wasm_i8x16_bitmask" => {
                        (0..16).fold(0u32, |m, i| m | (u32::from((a[i] >> 7) & 1) << i))
                    }
                    "wasm_i16x8_bitmask" => {
                        (0..8).fold(0u32, |m, i| m | (u32::from((u16_at(&a, i) >> 15) & 1) << i))
                    }
                    "wasm_i32x4_bitmask" => {
                        (0..4).fold(0u32, |m, i| m | (((u32_at(&a, i) >> 31) & 1) << i))
                    }
                    _ => (0..2).fold(0u32, |m, i| m | ((((u64_at(&a, i) >> 63) & 1) as u32) << i)),
                };
                write_s(self, u64::from(r))
            }
            "wasm_i8x16_shl" | "wasm_i8x16_shr_s" | "wasm_i8x16_shr_u" | "wasm_i16x8_shl"
            | "wasm_i16x8_shr_s" | "wasm_i16x8_shr_u" | "wasm_i32x4_shl" | "wasm_i32x4_shr_s"
            | "wasm_i32x4_shr_u" | "wasm_i64x2_shl" | "wasm_i64x2_shr_s" | "wasm_i64x2_shr_u" => {
                let a = tri!(read_v(self, 0));
                let sh = tri!(read_s(self, 1)) as u32;
                let mut out = [0u8; 16];
                if op_name.starts_with("wasm_i8x16") {
                    let s = sh & 7;
                    for i in 0..16 {
                        out[i] = match op_name {
                            "wasm_i8x16_shl" => a[i].wrapping_shl(s),
                            "wasm_i8x16_shr_s" => (a[i] as i8).wrapping_shr(s) as u8,
                            _ => a[i].wrapping_shr(s),
                        };
                    }
                } else if op_name.starts_with("wasm_i16x8") {
                    let s = sh & 15;
                    for i in 0..8 {
                        let v = u16_at(&a, i);
                        let r = match op_name {
                            "wasm_i16x8_shl" => v.wrapping_shl(s),
                            "wasm_i16x8_shr_s" => (v as i16).wrapping_shr(s) as u16,
                            _ => v.wrapping_shr(s),
                        };
                        put_u16(&mut out, i, r);
                    }
                } else if op_name.starts_with("wasm_i32x4") {
                    let s = sh & 31;
                    for i in 0..4 {
                        let v = u32_at(&a, i);
                        let r = match op_name {
                            "wasm_i32x4_shl" => v.wrapping_shl(s),
                            "wasm_i32x4_shr_s" => (v as i32).wrapping_shr(s) as u32,
                            _ => v.wrapping_shr(s),
                        };
                        put_u32(&mut out, i, r);
                    }
                } else {
                    let s = sh & 63;
                    for i in 0..2 {
                        let v = u64_at(&a, i);
                        let r = match op_name {
                            "wasm_i64x2_shl" => v.wrapping_shl(s),
                            "wasm_i64x2_shr_s" => (v as i64).wrapping_shr(s) as u64,
                            _ => v.wrapping_shr(s),
                        };
                        put_u64(&mut out, i, r);
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i8x16_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i8x16_abs" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).wrapping_abs() as u8)
                    }
                    "wasm_i8x16_neg" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).wrapping_neg() as u8)
                    }
                    "wasm_i8x16_popcnt" => (0..16).for_each(|i| out[i] = a[i].count_ones() as u8),
                    "wasm_i8x16_add" => (0..16).for_each(|i| out[i] = a[i].wrapping_add(b[i])),
                    "wasm_i8x16_add_sat_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).saturating_add(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_add_sat_u" => {
                        (0..16).for_each(|i| out[i] = a[i].saturating_add(b[i]))
                    }
                    "wasm_i8x16_sub" => (0..16).for_each(|i| out[i] = a[i].wrapping_sub(b[i])),
                    "wasm_i8x16_sub_sat_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).saturating_sub(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_sub_sat_u" => {
                        (0..16).for_each(|i| out[i] = a[i].saturating_sub(b[i]))
                    }
                    "wasm_i8x16_min_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).min(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_min_u" => (0..16).for_each(|i| out[i] = a[i].min(b[i])),
                    "wasm_i8x16_max_s" => {
                        (0..16).for_each(|i| out[i] = (a[i] as i8).max(b[i] as i8) as u8)
                    }
                    "wasm_i8x16_max_u" => (0..16).for_each(|i| out[i] = a[i].max(b[i])),
                    "wasm_i8x16_avgr_u" => (0..16).for_each(|i| {
                        out[i] = ((u16::from(a[i]) + u16::from(b[i]) + 1) >> 1) as u8
                    }),
                    "wasm_i8x16_narrow_i16x8_s" => {
                        (0..8).for_each(|i| {
                            out[i] = (u16_at(&a, i) as i16).clamp(-128, 127) as i8 as u8;
                            out[8 + i] = (u16_at(&b, i) as i16).clamp(-128, 127) as i8 as u8;
                        });
                    }
                    "wasm_i8x16_narrow_i16x8_u" => {
                        (0..8).for_each(|i| {
                            out[i] = (u16_at(&a, i) as i16).clamp(0, 255) as u8;
                            out[8 + i] = (u16_at(&b, i) as i16).clamp(0, 255) as u8;
                        });
                    }
                    _ => {
                        for i in 0..16 {
                            let cond = match op {
                                "wasm_i8x16_eq" => a[i] == b[i],
                                "wasm_i8x16_ne" => a[i] != b[i],
                                "wasm_i8x16_lt_s" => (a[i] as i8) < (b[i] as i8),
                                "wasm_i8x16_lt_u" => a[i] < b[i],
                                "wasm_i8x16_gt_s" => (a[i] as i8) > (b[i] as i8),
                                "wasm_i8x16_gt_u" => a[i] > b[i],
                                "wasm_i8x16_le_s" => (a[i] as i8) <= (b[i] as i8),
                                "wasm_i8x16_le_u" => a[i] <= b[i],
                                "wasm_i8x16_ge_s" => (a[i] as i8) >= (b[i] as i8),
                                "wasm_i8x16_ge_u" => a[i] >= b[i],
                                _ => false,
                            };
                            out[i] = if cond { 0xFF } else { 0 };
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i16x8_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i16x8_abs" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, (u16_at(&a, i) as i16).wrapping_abs() as u16)
                    }),
                    "wasm_i16x8_neg" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, (u16_at(&a, i) as i16).wrapping_neg() as u16)
                    }),
                    "wasm_i16x8_q15mulr_sat_s" => (0..8).for_each(|i| {
                        let p = (i32::from(u16_at(&a, i) as i16) * i32::from(u16_at(&b, i) as i16)
                            + 0x4000)
                            >> 15;
                        put_u16(
                            &mut out,
                            i,
                            p.clamp(i32::from(i16::MIN), i32::from(i16::MAX)) as i16 as u16,
                        );
                    }),
                    "wasm_i16x8_extadd_pairwise_i8x16_s" => (0..8).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (i16::from(a[i * 2] as i8) + i16::from(a[i * 2 + 1] as i8)) as u16,
                        );
                    }),
                    "wasm_i16x8_extadd_pairwise_i8x16_u" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, u16::from(a[i * 2]) + u16::from(a[i * 2 + 1]));
                    }),
                    "wasm_i16x8_extend_low_i8x16_s" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, a[i] as i8 as i16 as u16))
                    }
                    "wasm_i16x8_extend_high_i8x16_s" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, a[8 + i] as i8 as i16 as u16))
                    }
                    "wasm_i16x8_extend_low_i8x16_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(a[i])))
                    }
                    "wasm_i16x8_extend_high_i8x16_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(a[8 + i])))
                    }
                    "wasm_i16x8_narrow_i32x4_s" => (0..4).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (u32_at(&a, i) as i32).clamp(-32768, 32767) as i16 as u16,
                        );
                        put_u16(
                            &mut out,
                            4 + i,
                            (u32_at(&b, i) as i32).clamp(-32768, 32767) as i16 as u16,
                        );
                    }),
                    "wasm_i16x8_narrow_i32x4_u" => (0..4).for_each(|i| {
                        put_u16(&mut out, i, (u32_at(&a, i) as i32).clamp(0, 65535) as u16);
                        put_u16(
                            &mut out,
                            4 + i,
                            (u32_at(&b, i) as i32).clamp(0, 65535) as u16,
                        );
                    }),
                    "wasm_i16x8_extmul_low_i8x16_s" => (0..8).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (i16::from(a[i] as i8) * i16::from(b[i] as i8)) as u16,
                        )
                    }),
                    "wasm_i16x8_extmul_high_i8x16_s" => (0..8).for_each(|i| {
                        put_u16(
                            &mut out,
                            i,
                            (i16::from(a[8 + i] as i8) * i16::from(b[8 + i] as i8)) as u16,
                        )
                    }),
                    "wasm_i16x8_extmul_low_i8x16_u" => {
                        (0..8).for_each(|i| put_u16(&mut out, i, u16::from(a[i]) * u16::from(b[i])))
                    }
                    "wasm_i16x8_extmul_high_i8x16_u" => (0..8).for_each(|i| {
                        put_u16(&mut out, i, u16::from(a[8 + i]) * u16::from(b[8 + i]))
                    }),
                    _ => {
                        for i in 0..8 {
                            let x = u16_at(&a, i);
                            let y = u16_at(&b, i);
                            let r = match op {
                                "wasm_i16x8_add" => x.wrapping_add(y),
                                "wasm_i16x8_add_sat_s" => {
                                    (x as i16).saturating_add(y as i16) as u16
                                }
                                "wasm_i16x8_add_sat_u" => x.saturating_add(y),
                                "wasm_i16x8_sub" => x.wrapping_sub(y),
                                "wasm_i16x8_sub_sat_s" => {
                                    (x as i16).saturating_sub(y as i16) as u16
                                }
                                "wasm_i16x8_sub_sat_u" => x.saturating_sub(y),
                                "wasm_i16x8_mul" => x.wrapping_mul(y),
                                "wasm_i16x8_min_s" => (x as i16).min(y as i16) as u16,
                                "wasm_i16x8_min_u" => x.min(y),
                                "wasm_i16x8_max_s" => (x as i16).max(y as i16) as u16,
                                "wasm_i16x8_max_u" => x.max(y),
                                "wasm_i16x8_avgr_u" => {
                                    ((u32::from(x) + u32::from(y) + 1) >> 1) as u16
                                }
                                "wasm_i16x8_eq" => {
                                    if x == y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_ne" => {
                                    if x != y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_lt_s" => {
                                    if (x as i16) < (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_lt_u" => {
                                    if x < y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_gt_s" => {
                                    if (x as i16) > (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_gt_u" => {
                                    if x > y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_le_s" => {
                                    if (x as i16) <= (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_le_u" => {
                                    if x <= y {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_ge_s" => {
                                    if (x as i16) >= (y as i16) {
                                        0xFFFF
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i16x8_ge_u" if x >= y => 0xFFFF,
                                _ => 0,
                            };
                            put_u16(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i32x4_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i32x4_abs" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, (u32_at(&a, i) as i32).wrapping_abs() as u32)
                    }),
                    "wasm_i32x4_neg" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, (u32_at(&a, i) as i32).wrapping_neg() as u32)
                    }),
                    "wasm_i32x4_extadd_pairwise_i16x8_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (i32::from(u16_at(&a, i * 2) as i16)
                                + i32::from(u16_at(&a, i * 2 + 1) as i16))
                                as u32,
                        );
                    }),
                    "wasm_i32x4_extadd_pairwise_i16x8_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16_at(&a, i * 2)) + u32::from(u16_at(&a, i * 2 + 1)),
                        );
                    }),
                    "wasm_i32x4_extend_low_i16x8_s" => (0..4)
                        .for_each(|i| put_u32(&mut out, i, u16_at(&a, i) as i16 as i32 as u32)),
                    "wasm_i32x4_extend_high_i16x8_s" => (0..4)
                        .for_each(|i| put_u32(&mut out, i, u16_at(&a, 4 + i) as i16 as i32 as u32)),
                    "wasm_i32x4_extend_low_i16x8_u" => {
                        (0..4).for_each(|i| put_u32(&mut out, i, u32::from(u16_at(&a, i))))
                    }
                    "wasm_i32x4_extend_high_i16x8_u" => {
                        (0..4).for_each(|i| put_u32(&mut out, i, u32::from(u16_at(&a, 4 + i))))
                    }
                    "wasm_i32x4_dot_i16x8_s" => (0..4).for_each(|i| {
                        let p0 = i32::from(u16_at(&a, i * 2) as i16)
                            * i32::from(u16_at(&b, i * 2) as i16);
                        let p1 = i32::from(u16_at(&a, i * 2 + 1) as i16)
                            * i32::from(u16_at(&b, i * 2 + 1) as i16);
                        put_u32(&mut out, i, p0.wrapping_add(p1) as u32);
                    }),
                    "wasm_i32x4_extmul_low_i16x8_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (i32::from(u16_at(&a, i) as i16) * i32::from(u16_at(&b, i) as i16))
                                as u32,
                        )
                    }),
                    "wasm_i32x4_extmul_high_i16x8_s" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (i32::from(u16_at(&a, 4 + i) as i16)
                                * i32::from(u16_at(&b, 4 + i) as i16))
                                as u32,
                        )
                    }),
                    "wasm_i32x4_extmul_low_i16x8_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16_at(&a, i)) * u32::from(u16_at(&b, i)),
                        )
                    }),
                    "wasm_i32x4_extmul_high_i16x8_u" => (0..4).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            u32::from(u16_at(&a, 4 + i)) * u32::from(u16_at(&b, 4 + i)),
                        )
                    }),
                    "wasm_i32x4_trunc_sat_f32x4_s" => (0..4).for_each(|i| {
                        let f = f32::from_bits(u32_at(&a, i));
                        let v = if f.is_nan() { 0 } else { (f as i32) as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    "wasm_i32x4_trunc_sat_f32x4_u" => (0..4).for_each(|i| {
                        let f = f32::from_bits(u32_at(&a, i));
                        let v = if f.is_nan() || f < 0.0 { 0 } else { f as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    "wasm_i32x4_trunc_sat_f64x2_s_zero" => (0..2).for_each(|i| {
                        let d = f64::from_bits(u64_at(&a, i));
                        let v = if d.is_nan() { 0 } else { (d as i32) as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    "wasm_i32x4_trunc_sat_f64x2_u_zero" => (0..2).for_each(|i| {
                        let d = f64::from_bits(u64_at(&a, i));
                        let v = if d.is_nan() || d < 0.0 { 0 } else { d as u32 };
                        put_u32(&mut out, i, v);
                    }),
                    _ => {
                        for i in 0..4 {
                            let x = u32_at(&a, i);
                            let y = u32_at(&b, i);
                            let r = match op {
                                "wasm_i32x4_add" => x.wrapping_add(y),
                                "wasm_i32x4_sub" => x.wrapping_sub(y),
                                "wasm_i32x4_mul" => x.wrapping_mul(y),
                                "wasm_i32x4_min_s" => (x as i32).min(y as i32) as u32,
                                "wasm_i32x4_min_u" => x.min(y),
                                "wasm_i32x4_max_s" => (x as i32).max(y as i32) as u32,
                                "wasm_i32x4_max_u" => x.max(y),
                                "wasm_i32x4_eq" => {
                                    if x == y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_ne" => {
                                    if x != y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_lt_s" => {
                                    if (x as i32) < (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_lt_u" => {
                                    if x < y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_gt_s" => {
                                    if (x as i32) > (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_gt_u" => {
                                    if x > y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_le_s" => {
                                    if (x as i32) <= (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_le_u" => {
                                    if x <= y {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_ge_s" => {
                                    if (x as i32) >= (y as i32) {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i32x4_ge_u" if x >= y => u32::MAX,
                                _ => 0,
                            };
                            put_u32(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_i64x2_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_i64x2_abs" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, (u64_at(&a, i) as i64).wrapping_abs() as u64)
                    }),
                    "wasm_i64x2_neg" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, (u64_at(&a, i) as i64).wrapping_neg() as u64)
                    }),
                    "wasm_i64x2_extend_low_i32x4_s" => (0..2)
                        .for_each(|i| put_u64(&mut out, i, u32_at(&a, i) as i32 as i64 as u64)),
                    "wasm_i64x2_extend_high_i32x4_s" => (0..2)
                        .for_each(|i| put_u64(&mut out, i, u32_at(&a, 2 + i) as i32 as i64 as u64)),
                    "wasm_i64x2_extend_low_i32x4_u" => {
                        (0..2).for_each(|i| put_u64(&mut out, i, u64::from(u32_at(&a, i))))
                    }
                    "wasm_i64x2_extend_high_i32x4_u" => {
                        (0..2).for_each(|i| put_u64(&mut out, i, u64::from(u32_at(&a, 2 + i))))
                    }
                    "wasm_i64x2_extmul_low_i32x4_s" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            (i64::from(u32_at(&a, i) as i32) * i64::from(u32_at(&b, i) as i32))
                                as u64,
                        )
                    }),
                    "wasm_i64x2_extmul_high_i32x4_s" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            (i64::from(u32_at(&a, 2 + i) as i32)
                                * i64::from(u32_at(&b, 2 + i) as i32))
                                as u64,
                        )
                    }),
                    "wasm_i64x2_extmul_low_i32x4_u" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u64::from(u32_at(&a, i)) * u64::from(u32_at(&b, i)),
                        )
                    }),
                    "wasm_i64x2_extmul_high_i32x4_u" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            u64::from(u32_at(&a, 2 + i)) * u64::from(u32_at(&b, 2 + i)),
                        )
                    }),
                    _ => {
                        for i in 0..2 {
                            let x = u64_at(&a, i);
                            let y = u64_at(&b, i);
                            let r = match op {
                                "wasm_i64x2_add" => x.wrapping_add(y),
                                "wasm_i64x2_sub" => x.wrapping_sub(y),
                                "wasm_i64x2_mul" => x.wrapping_mul(y),
                                "wasm_i64x2_eq" => {
                                    if x == y {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_ne" => {
                                    if x != y {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_lt_s" => {
                                    if (x as i64) < (y as i64) {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_gt_s" => {
                                    if (x as i64) > (y as i64) {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_le_s" => {
                                    if (x as i64) <= (y as i64) {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_i64x2_ge_s" if (x as i64) >= (y as i64) => u64::MAX,
                                _ => 0,
                            };
                            put_u64(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_f32x4_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_f32x4_demote_f64x2_zero" => (0..2).for_each(|i| {
                        put_u32(
                            &mut out,
                            i,
                            (f64::from_bits(u64_at(&a, i)) as f32).to_bits(),
                        );
                    }),
                    "wasm_f32x4_convert_i32x4_s" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, ((u32_at(&a, i) as i32) as f32).to_bits());
                    }),
                    "wasm_f32x4_convert_i32x4_u" => (0..4).for_each(|i| {
                        put_u32(&mut out, i, (u32_at(&a, i) as f32).to_bits());
                    }),
                    _ => {
                        for i in 0..4 {
                            let fa = f32::from_bits(u32_at(&a, i));
                            let fb = f32::from_bits(u32_at(&b, i));
                            let r = match op {
                                "wasm_f32x4_abs" => fa.abs().to_bits(),
                                "wasm_f32x4_neg" => (-fa).to_bits(),
                                "wasm_f32x4_sqrt" => fa.sqrt().to_bits(),
                                "wasm_f32x4_ceil" => fa.ceil().to_bits(),
                                "wasm_f32x4_floor" => fa.floor().to_bits(),
                                "wasm_f32x4_trunc" => fa.trunc().to_bits(),
                                "wasm_f32x4_nearest" => fa.round_ties_even().to_bits(),
                                "wasm_f32x4_add" => (fa + fb).to_bits(),
                                "wasm_f32x4_sub" => (fa - fb).to_bits(),
                                "wasm_f32x4_mul" => (fa * fb).to_bits(),
                                "wasm_f32x4_div" => (fa / fb).to_bits(),
                                "wasm_f32x4_min" => f32_min(fa, fb).to_bits(),
                                "wasm_f32x4_max" => f32_max(fa, fb).to_bits(),
                                "wasm_f32x4_pmin" => (if fb < fa { fb } else { fa }).to_bits(),
                                "wasm_f32x4_pmax" => (if fa < fb { fb } else { fa }).to_bits(),
                                "wasm_f32x4_eq" => {
                                    if fa == fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_ne" => {
                                    if fa != fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_lt" => {
                                    if fa < fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_gt" => {
                                    if fa > fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_le" => {
                                    if fa <= fb {
                                        u32::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f32x4_ge" if fa >= fb => u32::MAX,
                                _ => 0,
                            };
                            put_u32(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            op if op.starts_with("wasm_f64x2_") => {
                let a = tri!(read_v(self, 0));
                let b = if insn.inputs.len() > 1 {
                    tri!(read_v(self, 1))
                } else {
                    [0u8; 16]
                };
                let mut out = [0u8; 16];
                match op {
                    "wasm_f64x2_promote_low_f32x4" => (0..2).for_each(|i| {
                        put_u64(
                            &mut out,
                            i,
                            f64::from(f32::from_bits(u32_at(&a, i))).to_bits(),
                        );
                    }),
                    "wasm_f64x2_convert_low_i32x4_s" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, f64::from(u32_at(&a, i) as i32).to_bits());
                    }),
                    "wasm_f64x2_convert_low_i32x4_u" => (0..2).for_each(|i| {
                        put_u64(&mut out, i, f64::from(u32_at(&a, i)).to_bits());
                    }),
                    _ => {
                        for i in 0..2 {
                            let fa = f64::from_bits(u64_at(&a, i));
                            let fb = f64::from_bits(u64_at(&b, i));
                            let r = match op {
                                "wasm_f64x2_abs" => fa.abs().to_bits(),
                                "wasm_f64x2_neg" => (-fa).to_bits(),
                                "wasm_f64x2_sqrt" => fa.sqrt().to_bits(),
                                "wasm_f64x2_ceil" => fa.ceil().to_bits(),
                                "wasm_f64x2_floor" => fa.floor().to_bits(),
                                "wasm_f64x2_trunc" => fa.trunc().to_bits(),
                                "wasm_f64x2_nearest" => fa.round_ties_even().to_bits(),
                                "wasm_f64x2_add" => (fa + fb).to_bits(),
                                "wasm_f64x2_sub" => (fa - fb).to_bits(),
                                "wasm_f64x2_mul" => (fa * fb).to_bits(),
                                "wasm_f64x2_div" => (fa / fb).to_bits(),
                                "wasm_f64x2_min" => f64_min(fa, fb).to_bits(),
                                "wasm_f64x2_max" => f64_max(fa, fb).to_bits(),
                                "wasm_f64x2_pmin" => (if fb < fa { fb } else { fa }).to_bits(),
                                "wasm_f64x2_pmax" => (if fa < fb { fb } else { fa }).to_bits(),
                                "wasm_f64x2_eq" => {
                                    if fa == fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_ne" => {
                                    if fa != fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_lt" => {
                                    if fa < fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_gt" => {
                                    if fa > fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_le" => {
                                    if fa <= fb {
                                        u64::MAX
                                    } else {
                                        0
                                    }
                                }
                                "wasm_f64x2_ge" if fa >= fb => u64::MAX,
                                _ => 0,
                            };
                            put_u64(&mut out, i, r);
                        }
                    }
                }
                write_v(self, out)
            }
            _ => StepControl::Next,
        }
    }

    pub(super) fn exec_ppc_vec_callother(&mut self, insn: &ZirInsn, op_name: &str) -> StepControl {
        let lane_u16 = |b: &[u8], i: usize, e: Endian| -> u16 {
            let a = [b[i], b[i + 1]];
            match e {
                Endian::Big => u16::from_be_bytes(a),
                Endian::Little => u16::from_le_bytes(a),
            }
        };
        let put_u16 = |b: &mut [u8], i: usize, v: u16, e: Endian| {
            let bytes = match e {
                Endian::Big => v.to_be_bytes(),
                Endian::Little => v.to_le_bytes(),
            };
            b[i..i + 2].copy_from_slice(&bytes);
        };
        let lane_u32 = |b: &[u8], i: usize, e: Endian| -> u32 {
            let a: [u8; 4] = b[i..i + 4].try_into().expect("4 bytes");
            match e {
                Endian::Big => u32::from_be_bytes(a),
                Endian::Little => u32::from_le_bytes(a),
            }
        };
        let put_u32 = |b: &mut [u8], i: usize, v: u32, e: Endian| {
            let bytes = match e {
                Endian::Big => v.to_be_bytes(),
                Endian::Little => v.to_le_bytes(),
            };
            b[i..i + 4].copy_from_slice(&bytes);
        };
        match op_name {
            "vmx_lvx" | "vsx_lxvw4x" | "vsx_lxvd2x" => {
                let raw_ea = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let ea = if op_name == "vmx_lvx" {
                    raw_ea & !0xFu64
                } else {
                    raw_ea
                };
                if let Err(stop) = self.check_win_access(ea, 16, windows_seh::WinAccess::Read) {
                    return StepControl::Stop(stop);
                }
                let words = self.read_words_vec(ea, 16);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            "vmx_stvx" | "vsx_stxvw4x" | "vsx_stxvd2x" => {
                let Some(vs_node) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let words = match self.try_read_vec512(vs_node) {
                    Ok(w) => w,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let raw_ea = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let ea = if op_name == "vmx_stvx" {
                    raw_ea & !0xFu64
                } else {
                    raw_ea
                };
                if let Err(stop) = self.check_win_access(ea, 16, windows_seh::WinAccess::Write) {
                    return StepControl::Stop(stop);
                }
                self.write_words_vec(ea, 16, &words);
                StepControl::Next
            }
            "vmx_lvsl" | "vmx_lvsr" => {
                let ea = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sh = (ea & 0xF) as u8;
                let mut out_bytes = [0u8; 16];
                for (i, slot) in out_bytes.iter_mut().enumerate() {
                    let base = if op_name == "vmx_lvsl" {
                        sh
                    } else {
                        16u8.wrapping_sub(sh)
                    };
                    *slot = (base.wrapping_add(i as u8)) & 0x1F;
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            "vmx_vspltisb" | "vmx_vspltish" | "vmx_vspltisw" => {
                let simm = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val as i64,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let mut out_bytes = [0u8; 16];
                match op_name {
                    "vmx_vspltisb" => out_bytes.fill(simm as u8),
                    "vmx_vspltish" => {
                        for i in (0..16).step_by(2) {
                            put_u16(&mut out_bytes, i, simm as u16, self.endian);
                        }
                    }
                    _ => {
                        for i in (0..16).step_by(4) {
                            put_u32(&mut out_bytes, i, simm as i32 as u32, self.endian);
                        }
                    }
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            "vmx_vspltb" | "vmx_vsplth" | "vmx_vspltw" | "vsx_xxspltw" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let vb = match self.try_read_vec512(in0) {
                    Ok(w) => Self::vec128_to_bytes(self.endian, w),
                    Err(stop) => return StepControl::Stop(stop),
                };
                let idx = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as usize;
                let mut out_bytes = [0u8; 16];
                match op_name {
                    "vmx_vspltb" => out_bytes.fill(vb[idx & 15]),
                    "vmx_vsplth" => {
                        let off = (idx & 7) * 2;
                        let sl = &vb[off..off + 2];
                        for chunk in out_bytes.as_chunks_mut::<2>().0 {
                            chunk.copy_from_slice(sl);
                        }
                    }
                    _ => {
                        let off = (idx & 3) * 4;
                        let sl = &vb[off..off + 4];
                        for chunk in out_bytes.as_chunks_mut::<4>().0 {
                            chunk.copy_from_slice(sl);
                        }
                    }
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
            _ => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let Some(in1) = insn.inputs.get(1) else {
                    return StepControl::Next;
                };
                let va = match self.try_read_vec512(in0) {
                    Ok(w) => Self::vec128_to_bytes(self.endian, w),
                    Err(stop) => return StepControl::Stop(stop),
                };
                let vb = match self.try_read_vec512(in1) {
                    Ok(w) => Self::vec128_to_bytes(self.endian, w),
                    Err(stop) => return StepControl::Stop(stop),
                };
                let mut out_bytes = [0u8; 16];
                let e = self.endian;
                match op_name {
                    "vmx_vaddubm" => (0..16).for_each(|i| out_bytes[i] = va[i].wrapping_add(vb[i])),
                    "vmx_vsububm" => (0..16).for_each(|i| out_bytes[i] = va[i].wrapping_sub(vb[i])),
                    "vmx_vadduhm" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).wrapping_add(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vsubuhm" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).wrapping_sub(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vadduwm" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).wrapping_add(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vsubuwm" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).wrapping_sub(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vand" => (0..16).for_each(|i| out_bytes[i] = va[i] & vb[i]),
                    "vmx_vor" => (0..16).for_each(|i| out_bytes[i] = va[i] | vb[i]),
                    "vmx_vxor" => (0..16).for_each(|i| out_bytes[i] = va[i] ^ vb[i]),
                    "vmx_vmaxub" => (0..16).for_each(|i| out_bytes[i] = va[i].max(vb[i])),
                    "vmx_vminub" => (0..16).for_each(|i| out_bytes[i] = va[i].min(vb[i])),
                    "vmx_vmaxsb" => {
                        (0..16).for_each(|i| out_bytes[i] = (va[i] as i8).max(vb[i] as i8) as u8)
                    }
                    "vmx_vminsb" => {
                        (0..16).for_each(|i| out_bytes[i] = (va[i] as i8).min(vb[i] as i8) as u8)
                    }
                    "vmx_vmaxuh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).max(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vminuh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            lane_u16(&va, i, e).min(lane_u16(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vmaxsh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            (lane_u16(&va, i, e) as i16).max(lane_u16(&vb, i, e) as i16) as u16,
                            e,
                        )
                    }),
                    "vmx_vminsh" => (0..16).step_by(2).for_each(|i| {
                        put_u16(
                            &mut out_bytes,
                            i,
                            (lane_u16(&va, i, e) as i16).min(lane_u16(&vb, i, e) as i16) as u16,
                            e,
                        )
                    }),
                    "vmx_vmaxuw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).max(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vminuw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            lane_u32(&va, i, e).min(lane_u32(&vb, i, e)),
                            e,
                        )
                    }),
                    "vmx_vmaxsw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            (lane_u32(&va, i, e) as i32).max(lane_u32(&vb, i, e) as i32) as u32,
                            e,
                        )
                    }),
                    "vmx_vminsw" => (0..16).step_by(4).for_each(|i| {
                        put_u32(
                            &mut out_bytes,
                            i,
                            (lane_u32(&va, i, e) as i32).min(lane_u32(&vb, i, e) as i32) as u32,
                            e,
                        )
                    }),
                    "vmx_vcmpequb" | "vmx_vcmpgtub" | "vmx_vcmpgtsb" | "vmx_vcmpequh"
                    | "vmx_vcmpgtuh" | "vmx_vcmpgtsh" | "vmx_vcmpequw" | "vmx_vcmpgtuw"
                    | "vmx_vcmpgtsw" => {
                        let rc = insn
                            .inputs
                            .get(2)
                            .and_then(|v| self.try_read_var(v).ok())
                            .unwrap_or(0);
                        let mut all_true = true;
                        let mut all_false = true;
                        match &op_name[op_name.len() - 2..] {
                            "ub" | "sb" => {
                                for i in 0..16 {
                                    let t = if op_name.contains("eq") {
                                        va[i] == vb[i]
                                    } else if op_name.ends_with("sb") {
                                        (va[i] as i8) > (vb[i] as i8)
                                    } else {
                                        va[i] > vb[i]
                                    };
                                    out_bytes[i] = if t { 0xFF } else { 0 };
                                    all_true &= t;
                                    all_false &= !t;
                                }
                            }
                            "uh" | "sh" => {
                                for i in (0..16).step_by(2) {
                                    let a = lane_u16(&va, i, e);
                                    let b = lane_u16(&vb, i, e);
                                    let t = if op_name.contains("eq") {
                                        a == b
                                    } else if op_name.ends_with("sh") {
                                        (a as i16) > (b as i16)
                                    } else {
                                        a > b
                                    };
                                    put_u16(&mut out_bytes, i, if t { 0xFFFF } else { 0 }, e);
                                    all_true &= t;
                                    all_false &= !t;
                                }
                            }
                            _ => {
                                for i in (0..16).step_by(4) {
                                    let a = lane_u32(&va, i, e);
                                    let b = lane_u32(&vb, i, e);
                                    let t = if op_name.contains("eq") {
                                        a == b
                                    } else if op_name.ends_with("sw") {
                                        (a as i32) > (b as i32)
                                    } else {
                                        a > b
                                    };
                                    put_u32(&mut out_bytes, i, if t { 0xFFFF_FFFF } else { 0 }, e);
                                    all_true &= t;
                                    all_false &= !t;
                                }
                            }
                        }
                        if rc != 0 {
                            let cr = self.get_reg("cr");
                            let cr6 = (if all_true { 0x8u64 } else { 0 })
                                | (if all_false { 0x2u64 } else { 0 });
                            self.set_reg("cr", (cr & !0xF0u64) | (cr6 << 4));
                        }
                    }
                    "vmx_vsumsws" => {
                        let mut acc = 0i64;
                        for i in (0..16).step_by(4) {
                            acc += i64::from(lane_u32(&va, i, e) as i32);
                        }
                        let tail = if e == Endian::Big {
                            lane_u32(&vb, 12, e) as i32
                        } else {
                            lane_u32(&vb, 0, e) as i32
                        };
                        let sum = (acc + i64::from(tail))
                            .clamp(i64::from(i32::MIN), i64::from(i32::MAX))
                            as i32 as u32;
                        let target_off = if e == Endian::Big { 12 } else { 0 };
                        put_u32(&mut out_bytes, target_off, sum, e);
                    }
                    "vmx_vmrghh" | "vmx_vmrglh" => {
                        let base = if op_name.contains("mrgh") { 0 } else { 8 };
                        for k in 0..4 {
                            let src = base + k * 2;
                            out_bytes[k * 4..k * 4 + 2].copy_from_slice(&va[src..src + 2]);
                            out_bytes[k * 4 + 2..k * 4 + 4].copy_from_slice(&vb[src..src + 2]);
                        }
                    }
                    "vmx_vmrghw" | "vmx_vmrglw" => {
                        let base = if op_name.contains("mrgh") { 0 } else { 8 };
                        for k in 0..2 {
                            let src = base + k * 4;
                            out_bytes[k * 8..k * 8 + 4].copy_from_slice(&va[src..src + 4]);
                            out_bytes[k * 8 + 4..k * 8 + 8].copy_from_slice(&vb[src..src + 4]);
                        }
                    }
                    "vmx_vpkuhum" => {
                        for k in 0..8 {
                            out_bytes[k] = lane_u16(&va, k * 2, e) as u8;
                            out_bytes[8 + k] = lane_u16(&vb, k * 2, e) as u8;
                        }
                    }
                    "vmx_vpkuwum" => {
                        for k in 0..4 {
                            put_u16(&mut out_bytes, k * 2, lane_u32(&va, k * 4, e) as u16, e);
                            put_u16(&mut out_bytes, 8 + k * 2, lane_u32(&vb, k * 4, e) as u16, e);
                        }
                    }
                    "vmx_vsel" => {
                        let Some(in2) = insn.inputs.get(2) else {
                            return StepControl::Next;
                        };
                        let vc = match self.try_read_vec512(in2) {
                            Ok(w) => Self::vec128_to_bytes(e, w),
                            Err(stop) => return StepControl::Stop(stop),
                        };
                        for i in 0..16 {
                            out_bytes[i] = (va[i] & !vc[i]) | (vb[i] & vc[i]);
                        }
                    }
                    "vmx_vperm" => {
                        let Some(in2) = insn.inputs.get(2) else {
                            return StepControl::Next;
                        };
                        let vc = match self.try_read_vec512(in2) {
                            Ok(w) => Self::vec128_to_bytes(e, w),
                            Err(stop) => return StepControl::Stop(stop),
                        };
                        let mut cat = [0u8; 32];
                        cat[0..16].copy_from_slice(&va);
                        cat[16..32].copy_from_slice(&vb);
                        for i in 0..16 {
                            out_bytes[i] = cat[(vc[i] & 0x1F) as usize];
                        }
                    }
                    "vmx_vsldoi" => {
                        let shb = insn
                            .inputs
                            .get(2)
                            .and_then(|v| self.try_read_var(v).ok())
                            .unwrap_or(0) as usize
                            & 0xF;
                        let mut cat = [0u8; 32];
                        cat[0..16].copy_from_slice(&va);
                        cat[16..32].copy_from_slice(&vb);
                        out_bytes.copy_from_slice(&cat[shb..shb + 16]);
                    }
                    "vsx_xxpermdi" => {
                        let dm = insn
                            .inputs
                            .get(2)
                            .and_then(|v| self.try_read_var(v).ok())
                            .unwrap_or(0) as usize;
                        let a_hi = ((dm >> 1) & 1) * 8;
                        let b_hi = (dm & 1) * 8;
                        out_bytes[0..8].copy_from_slice(&va[a_hi..a_hi + 8]);
                        out_bytes[8..16].copy_from_slice(&vb[b_hi..b_hi + 8]);
                    }
                    _ => {}
                }
                let words = Self::bytes_to_vec128(self.endian, out_bytes);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_vec512(out, words)
                {
                    return StepControl::Stop(stop);
                }
                StepControl::Next
            }
        }
    }

    pub(super) fn exec_rvv_callother(&mut self, insn: &ZirInsn, op_name: &str) -> StepControl {
        let masked = op_name.ends_with("_m");
        let base_op = op_name.strip_suffix("_m").unwrap_or(op_name);
        let read_lane_le = |buf: &[u8], idx: usize, sew: usize| -> u64 {
            let off = idx * sew;
            if off >= buf.len() {
                return 0;
            }
            let mut val = 0u64;
            for j in 0..sew.min(8).min(buf.len() - off) {
                val |= u64::from(buf[off + j]) << (j * 8);
            }
            val
        };
        let write_lane_le = |buf: &mut [u8], idx: usize, sew: usize, val: u64| {
            let off = idx * sew;
            if off + sew > buf.len() {
                return;
            }
            for j in 0..sew.min(8) {
                buf[off + j] = ((val >> (j * 8)) & 0xFF) as u8;
            }
        };
        let sew_mask = |sew: usize| -> u64 {
            if sew >= 8 {
                u64::MAX
            } else {
                (1u64 << (sew * 8)) - 1
            }
        };
        let sext_lane = |v: u64, sew: usize| -> i64 {
            match sew {
                1 => v as i8 as i64,
                2 => v as i16 as i64,
                4 => v as i32 as i64,
                _ => v as i64,
            }
        };
        let mask_buf = if masked {
            insn.inputs
                .last()
                .and_then(|v| self.rv_read_group(v, self.rv_vlen_bytes()).ok())
        } else {
            None
        };
        let mask_active = |idx: usize| -> bool {
            let Some(ref mb) = mask_buf else {
                return true;
            };
            ((mb.get(idx / 8).copied().unwrap_or(0) >> (idx % 8)) & 1) != 0
        };

        if let Some(elem_s) = base_op.strip_prefix("rvv_vle")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let ptr = match insn.inputs.first() {
                Some(v) => match self.try_read_var(v) {
                    Ok(val) => val,
                    Err(stop) => return StepControl::Stop(stop),
                },
                None => return StepControl::Next,
            };
            let elems = self.rv_active_elems(eb);
            let total_bytes = elems * eb;
            let mut buf = if masked && let Some(old_vd) = insn.inputs.get(1) {
                match self.rv_read_group(old_vd, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                }
            } else {
                vec![0u8; total_bytes]
            };
            if total_bytes > 0 {
                if let Err(stop) =
                    self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                for i in 0..elems {
                    if mask_active(i) {
                        let val = self.read_int(ptr + (i * eb) as u64, eb as u16);
                        write_lane_le(&mut buf, i, eb, val);
                    }
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            return StepControl::Next;
        }
        if let Some(elem_s) = base_op.strip_prefix("rvv_vse")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let Some(vs_node) = insn.inputs.first() else {
                return StepControl::Next;
            };
            let ptr = match insn.inputs.get(1) {
                Some(v) => match self.try_read_var(v) {
                    Ok(val) => val,
                    Err(stop) => return StepControl::Stop(stop),
                },
                None => return StepControl::Next,
            };
            let elems = self.rv_active_elems(eb);
            let total_bytes = elems * eb;
            let buf = match self.rv_read_group(vs_node, total_bytes) {
                Ok(b) => b,
                Err(stop) => return StepControl::Stop(stop),
            };
            if total_bytes > 0 {
                if let Err(stop) =
                    self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                for i in 0..elems {
                    if mask_active(i) {
                        let val = read_lane_le(&buf, i, eb);
                        self.write_int(ptr + (i * eb) as u64, val, eb as u16);
                    }
                }
            }
            return StepControl::Next;
        }
        if base_op == "rvv_vlm" || base_op == "rvv_vsm" {
            let byte_cnt = self.rv_active_elems(1).div_ceil(8).max(1);
            if base_op == "rvv_vlm" {
                let ptr = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                if let Err(stop) =
                    self.check_win_access(ptr, byte_cnt, windows_seh::WinAccess::Read)
                {
                    return StepControl::Stop(stop);
                }
                let raw = self.read_memory(ptr, byte_cnt);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &raw)
                {
                    return StepControl::Stop(stop);
                }
            } else if let (Some(vs_node), Some(ptr_node)) =
                (insn.inputs.first(), insn.inputs.get(1))
            {
                let ptr = match self.try_read_var(ptr_node) {
                    Ok(v) => v,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if let Err(stop) =
                    self.check_win_access(ptr, byte_cnt, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let buf = match self.rv_read_group(vs_node, byte_cnt) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                self.write_memory(ptr, &buf[..byte_cnt]);
            }
            return StepControl::Next;
        }
        if base_op.starts_with("rvv_vl") && base_op.contains("re") {
            let nregs = base_op
                .strip_prefix("rvv_vl")
                .and_then(|s| s.split("re").next())
                .and_then(|d| d.parse::<usize>().ok())
                .unwrap_or(1);
            let total_bytes = nregs * self.rv_vlen_bytes();
            let ptr = insn
                .inputs
                .first()
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0);
            if let Err(stop) = self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Read)
            {
                return StepControl::Stop(stop);
            }
            let raw = self.read_memory(ptr, total_bytes);
            if let Some(out) = &insn.output
                && let Err(stop) = self.rv_write_group(out, &raw)
            {
                return StepControl::Stop(stop);
            }
            return StepControl::Next;
        }
        if base_op.starts_with("rvv_vs") && base_op.ends_with('r') {
            let nregs = base_op
                .strip_prefix("rvv_vs")
                .and_then(|s| s.strip_suffix('r'))
                .and_then(|d| d.parse::<usize>().ok())
                .unwrap_or(1);
            let total_bytes = nregs * self.rv_vlen_bytes();
            if let (Some(vs_node), Some(ptr_node)) = (insn.inputs.first(), insn.inputs.get(1)) {
                let ptr = match self.try_read_var(ptr_node) {
                    Ok(v) => v,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if let Err(stop) =
                    self.check_win_access(ptr, total_bytes, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let buf = match self.rv_read_group(vs_node, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                self.write_memory(ptr, &buf[..total_bytes]);
            }
            return StepControl::Next;
        }
        if let Some(elem_s) = base_op.strip_prefix("rvv_vlse")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let ptr = insn
                .inputs
                .first()
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0);
            let stride = insn
                .inputs
                .get(1)
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0) as i64;
            let elems = self.rv_active_elems(eb);
            let total_bytes = elems * eb;
            let mut buf = vec![0u8; total_bytes];
            for i in 0..elems {
                if mask_active(i) {
                    let ea = ptr.wrapping_add_signed(stride.wrapping_mul(i as i64));
                    let val = self.read_int(ea, eb as u16);
                    write_lane_le(&mut buf, i, eb, val);
                }
            }
            if let Some(out) = &insn.output
                && let Err(stop) = self.rv_write_group(out, &buf)
            {
                return StepControl::Stop(stop);
            }
            return StepControl::Next;
        }
        if let Some(elem_s) = base_op.strip_prefix("rvv_vsse")
            && let Ok(bits) = elem_s.parse::<usize>()
        {
            let eb = (bits / 8).clamp(1, 8);
            let Some(vs_node) = insn.inputs.first() else {
                return StepControl::Next;
            };
            let ptr = insn
                .inputs
                .get(1)
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0);
            let stride = insn
                .inputs
                .get(2)
                .and_then(|v| self.try_read_var(v).ok())
                .unwrap_or(0) as i64;
            let elems = self.rv_active_elems(eb);
            let buf = match self.rv_read_group(vs_node, elems * eb) {
                Ok(b) => b,
                Err(stop) => return StepControl::Stop(stop),
            };
            for i in 0..elems {
                if mask_active(i) {
                    let ea = ptr.wrapping_add_signed(stride.wrapping_mul(i as i64));
                    self.write_int(ea, read_lane_le(&buf, i, eb), eb as u16);
                }
            }
            return StepControl::Next;
        }

        let sew = usize::from(self.rv_sew_bytes).clamp(1, 8);
        let elems = self.rv_active_elems(sew);
        let total_bytes = elems * sew;
        let mask = sew_mask(sew);
        let vlen = self.rv_vlen_bytes();

        match base_op {
            "rvv_vmv_v_v" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let words = match self.rv_read_group(in0, total_bytes.max(vlen)) {
                    Ok(w) => w,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if let Some(out) = &insn.output
                    && let Err(stop) =
                        self.rv_write_group(out, &words[..total_bytes.min(words.len())])
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmv_v_x" | "rvv_vmv_v_i" | "rvv_vfmv_v_f" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let mut out_buf = vec![0u8; total_bytes];
                for i in 0..elems {
                    write_lane_le(&mut out_buf, i, sew, val & mask);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmv_x_s" | "rvv_vfmv_f_s" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let buf = match self.rv_read_group(in0, sew) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let raw = read_lane_le(&buf, 0, sew);
                let val = if base_op == "rvv_vmv_x_s" {
                    sext_lane(raw, sew) as u64
                } else if sew == 4 {
                    raw | 0xFFFF_FFFF_0000_0000
                } else {
                    raw
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, val)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmv_s_x" | "rvv_vfmv_s_f" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let mut buf = insn
                    .output
                    .as_ref()
                    .and_then(|o| self.rv_read_group(o, vlen).ok())
                    .unwrap_or_else(|| vec![0u8; vlen]);
                write_lane_le(&mut buf, 0, sew, val & mask);
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vid_v" => {
                let mut out_buf = if masked && let Some(old_vd) = insn.inputs.first() {
                    self.rv_read_group(old_vd, total_bytes)
                        .unwrap_or_else(|_| vec![0u8; total_bytes])
                } else {
                    vec![0u8; total_bytes]
                };
                for i in 0..elems {
                    if mask_active(i) {
                        write_lane_le(&mut out_buf, i, sew, (i as u64) & mask);
                    }
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vcpop_m" | "rvv_vfirst_m" => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let mb = match self.rv_read_group(in0, vlen) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let mut count = 0u64;
                let mut first = -1i64;
                for i in 0..elems {
                    if mask_active(i) && ((mb.get(i / 8).copied().unwrap_or(0) >> (i % 8)) & 1) != 0
                    {
                        count += 1;
                        if first < 0 {
                            first = i as i64;
                        }
                    }
                }
                let res = if base_op == "rvv_vcpop_m" {
                    count
                } else {
                    first as u64
                };
                if let Some(out) = &insn.output
                    && let Err(stop) = self.try_write_var(out, res)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmerge_vvm" | "rvv_vmerge_vxm" | "rvv_vmerge_vim" => {
                let (Some(in0), Some(in1), Some(in2)) =
                    (insn.inputs.first(), insn.inputs.get(1), insn.inputs.get(2))
                else {
                    return StepControl::Next;
                };
                let vs2 = match self.rv_read_group(in0, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let v0 = match self.rv_read_group(in2, vlen) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let is_vv = base_op.ends_with("_vvm");
                let (vs1, scalar) = if is_vv {
                    (
                        match self.rv_read_group(in1, total_bytes) {
                            Ok(b) => b,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        0,
                    )
                } else {
                    (
                        Vec::new(),
                        match self.try_read_var(in1) {
                            Ok(v) => v,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                    )
                };
                let mut out_buf = vec![0u8; total_bytes];
                for i in 0..elems {
                    let bit = ((v0.get(i / 8).copied().unwrap_or(0) >> (i % 8)) & 1) != 0;
                    let v = if bit {
                        if is_vv {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar & mask
                        }
                    } else {
                        read_lane_le(&vs2, i, sew)
                    };
                    write_lane_le(&mut out_buf, i, sew, v);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            "rvv_vmacc_vv" | "rvv_vmacc_vx" | "rvv_vnmsac_vv" | "rvv_vnmsac_vx"
            | "rvv_vmadd_vv" | "rvv_vmadd_vx" | "rvv_vnmsub_vv" | "rvv_vnmsub_vx" => {
                let (Some(in_vd), Some(in1), Some(in2)) =
                    (insn.inputs.first(), insn.inputs.get(1), insn.inputs.get(2))
                else {
                    return StepControl::Next;
                };
                let vd_buf = match self.rv_read_group(in_vd, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let vs2 = match self.rv_read_group(in2, total_bytes) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let is_vv = base_op.ends_with("_vv");
                let (vs1, scalar) = if is_vv {
                    (
                        match self.rv_read_group(in1, total_bytes) {
                            Ok(b) => b,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        0,
                    )
                } else {
                    (
                        Vec::new(),
                        match self.try_read_var(in1) {
                            Ok(v) => v,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                    )
                };
                let mut out_buf = vd_buf.clone();
                for i in 0..elems {
                    if !mask_active(i) {
                        continue;
                    }
                    let acc = read_lane_le(&vd_buf, i, sew);
                    let a = if is_vv {
                        read_lane_le(&vs1, i, sew)
                    } else {
                        scalar & mask
                    };
                    let b = read_lane_le(&vs2, i, sew);
                    let res = match base_op {
                        "rvv_vmacc_vv" | "rvv_vmacc_vx" => a.wrapping_mul(b).wrapping_add(acc),
                        "rvv_vnmsac_vv" | "rvv_vnmsac_vx" => acc.wrapping_sub(a.wrapping_mul(b)),
                        "rvv_vmadd_vv" | "rvv_vmadd_vx" => a.wrapping_mul(acc).wrapping_add(b),
                        _ => b.wrapping_sub(a.wrapping_mul(acc)),
                    };
                    write_lane_le(&mut out_buf, i, sew, res & mask);
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
            _ => {
                let Some(in0) = insn.inputs.first() else {
                    return StepControl::Next;
                };
                let Some(in1) = insn.inputs.get(1) else {
                    return StepControl::Next;
                };
                let vs2 = match self.rv_read_group(in0, total_bytes.max(vlen)) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let is_vec2 = base_op.ends_with("_vv")
                    || base_op.ends_with("_vs")
                    || base_op.ends_with("_wv")
                    || base_op.ends_with("_mm");
                let (vs1, scalar) = if is_vec2 {
                    (
                        match self.rv_read_group(in1, total_bytes.max(vlen)) {
                            Ok(b) => b,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        0,
                    )
                } else {
                    (
                        Vec::new(),
                        match self.try_read_var(in1) {
                            Ok(v) => v,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                    )
                };
                let mut out_buf = if masked && let Some(old_vd) = insn.inputs.get(2) {
                    self.rv_read_group(old_vd, total_bytes.max(vlen))
                        .unwrap_or_else(|_| vec![0u8; total_bytes.max(vlen)])
                } else {
                    vec![0u8; total_bytes.max(vlen)]
                };
                if base_op.starts_with("rvv_vred") {
                    let mut acc = read_lane_le(&vs1, 0, sew);
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let v = read_lane_le(&vs2, i, sew);
                        acc = match base_op {
                            "rvv_vredsum_vs" => acc.wrapping_add(v),
                            "rvv_vredand_vs" => acc & v,
                            "rvv_vredor_vs" => acc | v,
                            "rvv_vredxor_vs" => acc ^ v,
                            "rvv_vredminu_vs" => acc.min(v),
                            "rvv_vredmaxu_vs" => acc.max(v),
                            "rvv_vredmin_vs" => (sext_lane(acc, sew).min(sext_lane(v, sew))) as u64,
                            _ => (sext_lane(acc, sew).max(sext_lane(v, sew))) as u64,
                        } & mask;
                    }
                    write_lane_le(&mut out_buf, 0, sew, acc);
                } else if base_op.starts_with("rvv_vms") {
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let a = read_lane_le(&vs2, i, sew);
                        let b = if is_vec2 {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar & mask
                        };
                        let sa = sext_lane(a, sew);
                        let sb = sext_lane(b, sew);
                        let cond = if base_op.starts_with("rvv_vmseq") {
                            a == b
                        } else if base_op.starts_with("rvv_vmsne") {
                            a != b
                        } else if base_op.starts_with("rvv_vmsltu") {
                            a < b
                        } else if base_op.starts_with("rvv_vmslt") {
                            sa < sb
                        } else if base_op.starts_with("rvv_vmsleu") {
                            a <= b
                        } else if base_op.starts_with("rvv_vmsle") {
                            sa <= sb
                        } else if base_op.starts_with("rvv_vmsgtu") {
                            a > b
                        } else {
                            sa > sb
                        };
                        let byte_i = i / 8;
                        if byte_i < out_buf.len() {
                            if cond {
                                out_buf[byte_i] |= 1 << (i % 8);
                            } else {
                                out_buf[byte_i] &= !(1 << (i % 8));
                            }
                        }
                    }
                } else if base_op.starts_with("rvv_vf") {
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let a = read_lane_le(&vs2, i, sew);
                        let b = if is_vec2 {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar
                        };
                        let r = if sew == 4 {
                            let fa = f32::from_bits(a as u32);
                            let fb = f32::from_bits(b as u32);
                            let res = if base_op.starts_with("rvv_vfadd") {
                                fa + fb
                            } else if base_op.starts_with("rvv_vfsub") {
                                fa - fb
                            } else if base_op.starts_with("rvv_vfmul") {
                                fa * fb
                            } else if base_op.starts_with("rvv_vfdiv") {
                                fa / fb
                            } else if base_op.starts_with("rvv_vfmin") {
                                fa.min(fb)
                            } else {
                                fa.max(fb)
                            };
                            u64::from(res.to_bits())
                        } else {
                            let fa = f64::from_bits(a);
                            let fb = f64::from_bits(b);
                            let res = if base_op.starts_with("rvv_vfadd") {
                                fa + fb
                            } else if base_op.starts_with("rvv_vfsub") {
                                fa - fb
                            } else if base_op.starts_with("rvv_vfmul") {
                                fa * fb
                            } else if base_op.starts_with("rvv_vfdiv") {
                                fa / fb
                            } else if base_op.starts_with("rvv_vfmin") {
                                fa.min(fb)
                            } else {
                                fa.max(fb)
                            };
                            res.to_bits()
                        };
                        write_lane_le(&mut out_buf, i, sew, r);
                    }
                } else if base_op.starts_with("rvv_vslide") {
                    let offset = usize::try_from(scalar).unwrap_or(elems);
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let v = if base_op.starts_with("rvv_vslideup") {
                            if i >= offset {
                                read_lane_le(&vs2, i - offset, sew)
                            } else {
                                read_lane_le(&out_buf, i, sew)
                            }
                        } else if base_op.starts_with("rvv_vslidedown") {
                            if i + offset < elems {
                                read_lane_le(&vs2, i + offset, sew)
                            } else {
                                0
                            }
                        } else if base_op == "rvv_vslide1up_vx" {
                            if i == 0 {
                                scalar & mask
                            } else {
                                read_lane_le(&vs2, i - 1, sew)
                            }
                        } else if i + 1 < elems {
                            read_lane_le(&vs2, i + 1, sew)
                        } else {
                            scalar & mask
                        };
                        write_lane_le(&mut out_buf, i, sew, v & mask);
                    }
                } else if base_op.starts_with("rvv_vrgather") {
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let idx = if is_vec2 {
                            read_lane_le(&vs1, i, sew) as usize
                        } else {
                            scalar as usize
                        };
                        let v = if idx < elems {
                            read_lane_le(&vs2, idx, sew)
                        } else {
                            0
                        };
                        write_lane_le(&mut out_buf, i, sew, v);
                    }
                } else {
                    let sh_mask = ((sew * 8) - 1) as u32;
                    for i in 0..elems {
                        if !mask_active(i) {
                            continue;
                        }
                        let a = read_lane_le(&vs2, i, sew);
                        let b = if is_vec2 {
                            read_lane_le(&vs1, i, sew)
                        } else {
                            scalar & mask
                        };
                        let sa = sext_lane(a, sew);
                        let sb = sext_lane(b, sew);
                        let r = if base_op.starts_with("rvv_vadd_") {
                            a.wrapping_add(b)
                        } else if base_op.starts_with("rvv_vsub_") {
                            a.wrapping_sub(b)
                        } else if base_op.starts_with("rvv_vrsub_") {
                            b.wrapping_sub(a)
                        } else if base_op.starts_with("rvv_vmul_") {
                            a.wrapping_mul(b)
                        } else if base_op.starts_with("rvv_vmulh_") {
                            ((i128::from(sa) * i128::from(sb)) >> (sew * 8)) as u64
                        } else if base_op.starts_with("rvv_vmulhu_") {
                            ((u128::from(a) * u128::from(b)) >> (sew * 8)) as u64
                        } else if base_op.starts_with("rvv_vdivu_") {
                            a.checked_div(b).unwrap_or(u64::MAX)
                        } else if base_op.starts_with("rvv_vdiv_") {
                            if sb == 0 {
                                u64::MAX
                            } else {
                                sa.wrapping_div(sb) as u64
                            }
                        } else if base_op.starts_with("rvv_vremu_") {
                            a.checked_rem(b).unwrap_or(a)
                        } else if base_op.starts_with("rvv_vrem_") {
                            if sb == 0 {
                                a
                            } else {
                                sa.wrapping_rem(sb) as u64
                            }
                        } else if base_op.starts_with("rvv_vminu_") {
                            a.min(b)
                        } else if base_op.starts_with("rvv_vmin_") {
                            sa.min(sb) as u64
                        } else if base_op.starts_with("rvv_vmaxu_") {
                            a.max(b)
                        } else if base_op.starts_with("rvv_vmax_") {
                            sa.max(sb) as u64
                        } else if base_op.starts_with("rvv_vsll_") {
                            a.wrapping_shl((b as u32) & sh_mask)
                        } else if base_op.starts_with("rvv_vsrl_") {
                            a.wrapping_shr((b as u32) & sh_mask)
                        } else if base_op.starts_with("rvv_vsra_") {
                            sa.wrapping_shr((b as u32) & sh_mask) as u64
                        } else if base_op.starts_with("rvv_vxor_") {
                            a ^ b
                        } else if base_op.starts_with("rvv_vand_") {
                            a & b
                        } else {
                            a | b
                        };
                        write_lane_le(&mut out_buf, i, sew, r & mask);
                    }
                }
                if let Some(out) = &insn.output
                    && let Err(stop) = self.rv_write_group(out, &out_buf)
                {
                    return StepControl::Stop(stop);
                }
            }
        }
        StepControl::Next
    }
}
