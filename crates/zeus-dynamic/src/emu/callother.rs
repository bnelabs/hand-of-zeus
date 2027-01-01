use super::*;

impl ZirEmulator {
    pub(super) fn exec_callother(&mut self, insn: &ZirInsn) -> StepControl {
        let op_name = insn
            .note
            .as_deref()
            .and_then(|n| n.strip_prefix("pcodeop:"))
            .or(insn.note.as_deref())
            .unwrap_or("pcodeop");

        let write_out = |emu: &mut Self, value: u64| -> StepControl {
            if let Some(out) = &insn.output
                && let Err(stop) = emu.try_write_var(out, value)
            {
                return StepControl::Stop(stop);
            }
            StepControl::Next
        };

        match op_name {
            "ppc_mfspr" => {
                let raw_spr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let name = Self::ppc_spr_name(raw_spr);
                let val = self.get_reg(&name);
                return write_out(self, val);
            }
            "ppc_mtspr" => {
                let raw_spr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let val = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let name = Self::ppc_spr_name(raw_spr);
                self.set_reg(&name, val);
                return StepControl::Next;
            }
            "ppc_sc" | "arm_svc" | "sh_trapa" | "rv_ecall" | "rv_ebreak" | "mips_syscall"
            | "mips_break" | "mips_tlbr" | "mips_tlbwi" | "mips_tlbwr" | "mips_tlbp" => {
                return StepControl::Next;
            }
            "arm_rbit" | "arm_rev" | "arm_rev16" | "arm_rev32" | "arm_revsh" => {
                let raw64 = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let out_bytes = insn.output.as_ref().map_or(4, |v| v.size);
                let raw = raw64 as u32;
                let res = match op_name {
                    "arm_rbit" if out_bytes == 8 => raw64.reverse_bits(),
                    "arm_rbit" => u64::from(raw.reverse_bits()),
                    "arm_rev" if out_bytes == 8 => raw64.swap_bytes(),
                    "arm_rev" => u64::from(raw.swap_bytes()),
                    "arm_rev32" => {
                        let lo = (raw64 as u32).swap_bytes();
                        let hi = ((raw64 >> 32) as u32).swap_bytes();
                        u64::from(lo) | (u64::from(hi) << 32)
                    }
                    "arm_rev16" if out_bytes == 8 => {
                        ((raw64 & 0x00FF_00FF_00FF_00FF) << 8)
                            | ((raw64 & 0xFF00_FF00_FF00_FF00) >> 8)
                    }
                    "arm_rev16" => {
                        u64::from(((raw & 0x00FF_00FF) << 8) | ((raw & 0xFF00_FF00) >> 8))
                    }
                    _ => u64::from((raw as u16).swap_bytes() as i16 as i32 as u32),
                };
                return write_out(self, res);
            }
            "arm_mrc" => {
                let key = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let val = u64::from(self.arm_cp15.get(&key).copied().unwrap_or(0));
                return write_out(self, val);
            }
            "arm_mcr" => {
                let key = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                self.arm_cp15.insert(key, val);
                return StepControl::Next;
            }
            "c28x_divf32" | "c28x_sqrtf32" | "c28x_sinpuf32" | "c28x_cospuf32"
            | "c28x_atanpuf32" => {
                let a = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let b = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let res = automotive::c28x_tmu(op_name, a, b);
                return write_out(self, u64::from(res));
            }
            "lzcount" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn.inputs.first().map_or(8, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let mask = if bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                let res =
                    u64::from(((val & mask) << (64 - bits)).leading_zeros()).min(u64::from(bits));
                return write_out(self, res);
            }
            "popcount" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn.inputs.first().map_or(8, |v| v.size).clamp(1, 8);
                let bits = u32::from(sz) * 8;
                let mask = if bits >= 64 {
                    u64::MAX
                } else {
                    (1u64 << bits) - 1
                };
                return write_out(self, u64::from((val & mask).count_ones()));
            }
            "abs" | "sqrt" | "ceil" | "floor" | "round" | "round_away" | "nan" | "float2float" => {
                let sz = insn.inputs.first().map_or(8, |v| v.size);
                let out_sz = insn.output.as_ref().map_or(sz, |o| o.size);
                let raw = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let res = if sz == 4 {
                    let f = f32::from_bits(raw as u32);
                    match op_name {
                        "nan" => u64::from(f.is_nan()),
                        "float2float" => {
                            if out_sz >= 8 {
                                f64::from(f).to_bits()
                            } else {
                                u64::from(f.to_bits())
                            }
                        }
                        "abs" => u64::from(f.abs().to_bits()),
                        "sqrt" => u64::from(f.sqrt().to_bits()),
                        "ceil" => u64::from(f.ceil().to_bits()),
                        "floor" => u64::from(f.floor().to_bits()),
                        "round_away" => u64::from(f.round().to_bits()),
                        _ => u64::from(f.round_ties_even().to_bits()),
                    }
                } else {
                    let f = f64::from_bits(raw);
                    match op_name {
                        "nan" => u64::from(f.is_nan()),
                        "float2float" => {
                            if out_sz <= 4 {
                                u64::from((f as f32).to_bits())
                            } else {
                                f.to_bits()
                            }
                        }
                        "abs" => f.abs().to_bits(),
                        "sqrt" => f.sqrt().to_bits(),
                        "ceil" => f.ceil().to_bits(),
                        "floor" => f.floor().to_bits(),
                        "round_away" => f.round().to_bits(),
                        _ => f.round_ties_even().to_bits(),
                    }
                };
                return write_out(self, res);
            }
            s if s.starts_with("vmx_") || s.starts_with("vsx_") => {
                return self.exec_ppc_vec_callother(insn, s);
            }
            "mips_clz" | "mips_clo" => {
                let x = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val as u32,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let count = if op_name == "mips_clz" {
                    x.leading_zeros()
                } else {
                    x.leading_ones()
                };
                return write_out(self, u64::from(count));
            }
            "rv_mulhsu" => {
                let a = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let b = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let prod = ((a as i64 as i128).wrapping_mul(u128::from(b) as i128) >> 64) as u64;
                return write_out(self, prod);
            }
            "rv_lr_w" | "rv_lr_d" => {
                let ptr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let bytes = if op_name == "rv_lr_w" { 4 } else { 8 };
                if let Err(stop) = self.check_win_access(ptr, bytes, windows_seh::WinAccess::Read) {
                    return StepControl::Stop(stop);
                }
                self.rv_reservation = Some(ptr);
                let raw = self.read_int(ptr, bytes as u16);
                let val = if bytes == 4 {
                    raw as i32 as i64 as u64
                } else {
                    raw
                };
                return write_out(self, val);
            }
            "rv_sc_w" | "rv_sc_d" => {
                let ptr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let val = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let bytes = if op_name == "rv_sc_w" { 4 } else { 8 };
                let ok = self.rv_reservation == Some(ptr);
                self.rv_reservation = None;
                if ok {
                    if let Err(stop) =
                        self.check_win_access(ptr, bytes, windows_seh::WinAccess::Write)
                    {
                        return StepControl::Stop(stop);
                    }
                    self.write_int(ptr, val, bytes as u16);
                    return write_out(self, 0);
                }
                return write_out(self, 1);
            }
            s if s.starts_with("rv_amo") => {
                let is_word = s.ends_with("_w");
                let bytes = if is_word { 4 } else { 8 };
                let ptr = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => return StepControl::Next,
                };
                let rhs = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                if let Err(stop) = self.check_win_access(ptr, bytes, windows_seh::WinAccess::Read) {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) = self.check_win_access(ptr, bytes, windows_seh::WinAccess::Write)
                {
                    return StepControl::Stop(stop);
                }
                let raw_old = self.read_int(ptr, bytes as u16);
                let old_sext = if is_word {
                    raw_old as i32 as i64 as u64
                } else {
                    raw_old
                };
                let rhs_sext = if is_word {
                    rhs as i32 as i64 as u64
                } else {
                    rhs
                };
                let new_val = if s.starts_with("rv_amoswap") {
                    rhs
                } else if s.starts_with("rv_amoadd") {
                    old_sext.wrapping_add(rhs_sext)
                } else if s.starts_with("rv_amoxor") {
                    old_sext ^ rhs_sext
                } else if s.starts_with("rv_amoand") {
                    old_sext & rhs_sext
                } else if s.starts_with("rv_amoor") {
                    old_sext | rhs_sext
                } else if s.starts_with("rv_amominu") {
                    if is_word {
                        u64::from((raw_old as u32).min(rhs as u32))
                    } else {
                        raw_old.min(rhs)
                    }
                } else if s.starts_with("rv_amomaxu") {
                    if is_word {
                        u64::from((raw_old as u32).max(rhs as u32))
                    } else {
                        raw_old.max(rhs)
                    }
                } else if s.starts_with("rv_amomin") {
                    if is_word {
                        ((raw_old as i32).min(rhs as i32)) as i64 as u64
                    } else {
                        (old_sext as i64).min(rhs_sext as i64) as u64
                    }
                } else if s.starts_with("rv_amomax") {
                    if is_word {
                        ((raw_old as i32).max(rhs as i32)) as i64 as u64
                    } else {
                        (old_sext as i64).max(rhs_sext as i64) as u64
                    }
                } else {
                    rhs
                };
                self.write_int(ptr, new_val, bytes as u16);
                return write_out(self, old_sext);
            }
            "rv_fcvt_s_d" => {
                let raw = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let f = f64::from_bits(raw) as f32;
                return write_out(self, u64::from(f.to_bits()));
            }
            "rv_fcvt_d_s" => {
                let raw = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val as u32,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let d = f64::from(f32::from_bits(raw));
                return write_out(self, d.to_bits());
            }
            "rv_csrrw" | "rv_csrrs" | "rv_csrrc" | "rv_csrrwi" | "rv_csrrsi" | "rv_csrrci" => {
                let csr_id = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let src = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let name = Self::rv_csr_name(csr_id);
                let old = match csr_id {
                    0xC20 => self.rv_vl.unwrap_or(0),
                    0xC21 => self.rv_vtype,
                    0xC22 => self.rv_vlen_bytes() as u64,
                    _ => self.get_reg(&name),
                };
                let next = if op_name.starts_with("rv_csrrw") {
                    Some(src)
                } else if op_name.starts_with("rv_csrrs") {
                    (src != 0).then_some(old | src)
                } else {
                    (src != 0).then_some(old & !src)
                };
                if let Some(v) = next {
                    self.set_reg(&name, v);
                }
                return write_out(self, old);
            }
            "rvv_vsetvli" | "rvv_vsetivli" | "rvv_vsetvl" => {
                let avl = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let (sew, lmul_x8, vtype_val) = if op_name == "rvv_vsetvl" {
                    let vtype = match insn.inputs.get(1) {
                        Some(v) => match self.try_read_var(v) {
                            Ok(val) => val,
                            Err(stop) => return StepControl::Stop(stop),
                        },
                        None => 0,
                    };
                    let vsew = (vtype >> 3) & 0x7;
                    let sew_b = match vsew {
                        0 => 1u16,
                        1 => 2,
                        2 => 4,
                        3 => 8,
                        _ => 4,
                    };
                    let lmul = match vtype & 0x7 {
                        0 => 8u16,
                        1 => 16,
                        2 => 32,
                        3 => 64,
                        5 => 1,
                        6 => 2,
                        7 => 4,
                        _ => 8,
                    };
                    (sew_b, lmul, vtype)
                } else {
                    let sew = insn
                        .inputs
                        .get(1)
                        .and_then(|v| self.try_read_var(v).ok())
                        .unwrap_or(4)
                        .clamp(1, 8) as u16;
                    let lmul = insn
                        .inputs
                        .get(2)
                        .and_then(|v| self.try_read_var(v).ok())
                        .unwrap_or(8)
                        .clamp(1, 64) as u16;
                    let vsew = match sew {
                        1 => 0u64,
                        2 => 1,
                        4 => 2,
                        _ => 3,
                    };
                    let vlmul = match lmul {
                        1 => 5u64,
                        2 => 6,
                        4 => 7,
                        8 => 0,
                        16 => 1,
                        32 => 2,
                        _ => 3,
                    };
                    (sew, lmul, (vsew << 3) | vlmul)
                };
                self.rv_sew_bytes = sew;
                self.rv_lmul_x8 = lmul_x8;
                self.rv_vtype = vtype_val;
                let vlen = self.rv_vlen_bytes();
                let vlmax = ((vlen * usize::from(lmul_x8)) / (usize::from(sew) * 8)).max(1) as u64;
                let vl = avl.min(vlmax);
                self.rv_vl = Some(vl);
                self.set_reg("vl", vl);
                self.set_reg("vtype", vtype_val);
                if let Some(out) = &insn.output {
                    let is_zero = out
                        .name
                        .as_deref()
                        .is_some_and(|n| matches!(n, "zero" | "x0"));
                    if !is_zero && let Err(stop) = self.try_write_var(out, vl) {
                        return StepControl::Stop(stop);
                    }
                }
                return StepControl::Next;
            }
            s if s.starts_with("rvv_") => {
                return self.exec_rvv_callother(insn, s);
            }
            "xtensa_call_win" => {
                let inc = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u8;
                let mut saved = [0u64; 16];
                for (i, slot) in saved.iter_mut().enumerate() {
                    *slot = self.get_reg(&format!("a{i}"));
                }
                let caller_sp = saved[1];
                self.xtensa_win_stack.push((inc, saved, caller_sp));
                let shift = usize::from(inc);
                for i in 0..16 {
                    let val = if i + shift < 16 { saved[i + shift] } else { 0 };
                    self.set_reg(&format!("a{i}"), val);
                }
                if saved.get(1 + shift).copied().unwrap_or(0) == 0 {
                    self.set_reg("a1", caller_sp);
                }
                return StepControl::Next;
            }
            "xtensa_entry" => {
                let fs = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let base_sp = self
                    .xtensa_win_stack
                    .last()
                    .map(|w| w.2)
                    .unwrap_or_else(|| self.get_reg("a1"));
                self.set_reg("a1", base_sp.wrapping_sub(fs));
                return StepControl::Next;
            }
            "xtensa_retw" => {
                if let Some((inc, mut caller_a, _)) = self.xtensa_win_stack.pop() {
                    let callee_ret = self.get_reg("a2");
                    let slot = usize::from(inc) + 2;
                    if slot < 16 {
                        caller_a[slot] = callee_ret;
                    }
                    for (i, &val) in caller_a.iter().enumerate() {
                        self.set_reg(&format!("a{i}"), val);
                    }
                    self.xtensa_last_retw = Some((inc, callee_ret));
                }
                return StepControl::Next;
            }
            "tricore_save_upper" => {
                let regs = [
                    "a10", "a11", "a12", "a13", "a14", "a15", "d8", "d9", "d10", "d11", "d12",
                    "d13", "d14", "d15", "pcxi", "psw",
                ];
                let mut saved = [0u64; 16];
                for (i, name) in regs.iter().enumerate() {
                    saved[i] = self.get_reg(name);
                }
                self.tricore_csa_upper.push(saved);
                return StepControl::Next;
            }
            "tricore_restore_upper" => {
                if let Some(saved) = self.tricore_csa_upper.pop() {
                    let regs = [
                        "a10", "a11", "a12", "a13", "a14", "a15", "d8", "d9", "d10", "d11", "d12",
                        "d13", "d14", "d15", "pcxi", "psw",
                    ];
                    for (i, name) in regs.iter().enumerate() {
                        self.set_reg(name, saved[i]);
                    }
                }
                return StepControl::Next;
            }
            "tricore_svlcx" => {
                let regs = [
                    "a2", "a3", "a4", "a5", "a6", "a7", "d0", "d1", "d2", "d3", "d4", "d5", "d6",
                    "d7", "pcxi", "a11",
                ];
                let mut saved = [0u64; 16];
                for (i, name) in regs.iter().enumerate() {
                    saved[i] = self.get_reg(name);
                }
                self.tricore_csa_lower.push(saved);
                return StepControl::Next;
            }
            "tricore_rslcx" => {
                if let Some(saved) = self.tricore_csa_lower.pop() {
                    let regs = [
                        "a2", "a3", "a4", "a5", "a6", "a7", "d0", "d1", "d2", "d3", "d4", "d5",
                        "d6", "d7", "pcxi", "a11",
                    ];
                    for (i, name) in regs.iter().enumerate() {
                        self.set_reg(name, saved[i]);
                    }
                }
                return StepControl::Next;
            }
            "tricore_mfcr" => {
                let csfr_id = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let val = if let Some(reg) = tricore_csfr_register(csfr_id) {
                    self.get_reg(reg)
                } else {
                    u64::from(self.tricore_csfr.get(&csfr_id).copied().unwrap_or(0))
                };
                return write_out(self, val);
            }
            "tricore_mtcr" => {
                let csfr_id = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                if let Some(reg) = tricore_csfr_register(csfr_id) {
                    self.set_reg(reg, u64::from(val));
                } else {
                    self.tricore_csfr.insert(csfr_id, val);
                }
                return StepControl::Next;
            }
            "tricore_crc32" => {
                let seed = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let word = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                // Infineon TriCore CRC32: IEEE 802.3 0xEDB88320 over 4 bytes (big-endian word)
                let mut crc = !seed;
                for byte in word.to_be_bytes() {
                    crc ^= u32::from(byte);
                    for _ in 0..8 {
                        crc = if crc & 1 != 0 {
                            (crc >> 1) ^ 0xEDB8_8320
                        } else {
                            crc >> 1
                        };
                    }
                }
                return write_out(self, u64::from(!crc));
            }
            "tricore_crcn" => {
                let seed = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let data = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let mut crc = seed ^ (data & 0xFFFF);
                for _ in 0..16 {
                    crc = if crc & 0x8000 != 0 {
                        (crc << 1) ^ 0x1021
                    } else {
                        crc << 1
                    };
                }
                return write_out(self, u64::from(crc & 0xFFFF));
            }
            "tricore_isync" | "tricore_dsync" | "tricore_wait" | "tricore_syscall"
            | "tricore_trapv" | "tricore_trapsv" => {
                return StepControl::Next;
            }
            "tricore_disable" => {
                let icr = self.tricore_csfr.get(&0xfe2c).copied().unwrap_or(0);
                self.tricore_csfr.insert(0xfe2c, icr & !0x8000);
                return StepControl::Next;
            }
            "tricore_enable" => {
                let icr = self.tricore_csfr.get(&0xfe2c).copied().unwrap_or(0);
                self.tricore_csfr.insert(0xfe2c, icr | 0x8000);
                return StepControl::Next;
            }
            "tricore_disable_save" => {
                let icr = self.tricore_csfr.get(&0xfe2c).copied().unwrap_or(0);
                let old_ie = u64::from((icr >> 15) & 1);
                self.tricore_csfr.insert(0xfe2c, icr & !0x8000);
                return write_out(self, old_ie);
            }
            "tricore_restore_ie" => {
                let val = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let icr = self.tricore_csfr.get(&0xfe2c).copied().unwrap_or(0);
                let next = (icr & !0x8000) | (((val as u32) & 1) << 15);
                self.tricore_csfr.insert(0xfe2c, next);
                return StepControl::Next;
            }
            op if op.starts_with("tricore_") => {
                let mut args = [0; 6];
                for (arg, input) in args.iter_mut().zip(&insn.inputs) {
                    match self.try_read_var(input) {
                        Ok(value) => *arg = value,
                        Err(stop) => return StepControl::Stop(stop),
                    }
                }
                if let Some(result) = automotive::tricore_arithmetic(op, args) {
                    return write_out(self, result);
                }
            }
            "rx_fadd" | "rx_fsub" | "rx_fmul" | "rx_fdiv" | "rx_itof" | "rx_ftoi" => {
                let [fpsw, a, b] = insn.inputs.as_slice() else {
                    return StepControl::Stop(EmuStopReason::Halted(format!(
                        "Invalid {op_name} operands"
                    )));
                };
                let mut args = [0; 3];
                for (arg, input) in args.iter_mut().zip([fpsw, a, b]) {
                    match self.try_read_var(input) {
                        Ok(value) => *arg = value as u32,
                        Err(stop) => return StepControl::Stop(stop),
                    }
                }
                let [fpsw, a, b] = args;
                if let Some(result) = automotive::rx_float(op_name, fpsw, a, b) {
                    return write_out(self, result);
                }
            }
            "rh850_reserve" | "rh850_store_conditional" => {
                let [address] = insn.inputs.as_slice() else {
                    return StepControl::Stop(EmuStopReason::Halted(format!(
                        "Invalid {op_name} operands"
                    )));
                };
                let word = match self.try_read_var(address) {
                    Ok(address) => address as u32,
                    Err(stop) => return StepControl::Stop(stop),
                };
                if op_name == "rh850_reserve" {
                    self.rh850_reservation = Some(word);
                    return StepControl::Next;
                }
                let success = self.rh850_reservation.take() == Some(word);
                return write_out(self, u64::from(success));
            }
            "rh850_fma" | "rh850_float_to_word" | "rh850_float_to_uword" => {
                let [a, b, c] = insn.inputs.as_slice() else {
                    return StepControl::Stop(EmuStopReason::Halted(format!(
                        "Invalid {op_name} operands"
                    )));
                };
                let mut args = [0; 3];
                for (arg, input) in args.iter_mut().zip([a, b, c]) {
                    match self.try_read_var(input) {
                        Ok(value) => *arg = value,
                        Err(stop) => return StepControl::Stop(stop),
                    }
                }
                let [x, y, z] = args;
                if op_name == "rh850_fma" {
                    let x = f32::from_bits(x as u32);
                    let y = f32::from_bits(y as u32);
                    let z = f32::from_bits(z as u32);
                    return write_out(self, u64::from(x.mul_add(y, z).to_bits()));
                }
                let fpsr = y as u32;
                let float = |bits: u64| {
                    if a.size == 4 {
                        let value = f32::from_bits(bits as u32);
                        if fpsr & (1 << 17) != 0 && value.is_subnormal() {
                            0.0
                        } else {
                            f64::from(value)
                        }
                    } else {
                        let value = f64::from_bits(bits);
                        if fpsr & (1 << 17) != 0 && value.is_subnormal() {
                            0.0
                        } else {
                            value
                        }
                    }
                };
                let rounded = float(x).trunc();
                if op_name == "rh850_float_to_uword" {
                    let valid = (0.0..=f64::from(u32::MAX)).contains(&rounded);
                    let sticky = if valid {
                        u32::from(rounded != float(z))
                    } else {
                        1 << 4
                    };
                    return write_out(
                        self,
                        (u64::from(fpsr | sticky) << 32) | u64::from(rounded as u32),
                    );
                }
                let valid = (f64::from(i32::MIN)..=f64::from(i32::MAX)).contains(&rounded);
                let word = if rounded.is_nan() {
                    i32::MIN
                } else {
                    rounded as i32
                };
                let sticky = if !valid {
                    1 << 4
                } else {
                    u32::from(rounded != float(z))
                };
                return write_out(
                    self,
                    (u64::from(fpsr | sticky) << 32) | u64::from(word as u32),
                );
            }
            "c166_switch_context" => {
                let Some(input) = insn.inputs.first() else {
                    return StepControl::Stop(EmuStopReason::Halted(
                        "Missing C166 context pointer".into(),
                    ));
                };
                let value = match self.try_read_var(input) {
                    Ok(value) => value,
                    Err(stop) => return StepControl::Stop(stop),
                };
                // Bits 15:12 read as ones; an all-zero 11:9 selects the FC00 window.
                let mut next = 0xf000 | (value & 0x0ffe);
                if next & 0x0e00 == 0 {
                    next |= 0x0c00;
                }
                let old = self.get_reg("cp");
                if old != next {
                    for register in 0..16 {
                        let value = self.get_reg(&format!("r{register}"));
                        self.write_int(old + register * 2, value, 2);
                    }
                    for register in 0..16 {
                        let value = self.read_int(next + register * 2, 2);
                        self.set_reg(&format!("r{register}"), value);
                    }
                }
                return write_out(self, next);
            }
            "wasm_unreachable" => {
                return StepControl::Stop(EmuStopReason::Halted(format!(
                    "wasm trap: unreachable at 0x{:X}",
                    insn.address
                )));
            }
            "wasm_global_get" => {
                let idx = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as usize;
                let val = self.wasm_globals.get(idx).copied().unwrap_or(0);
                return write_out(self, val);
            }
            "wasm_global_set" => {
                let idx = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as usize;
                let val = match insn.inputs.get(1) {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                if let Some(slot) = self.wasm_globals.get_mut(idx) {
                    *slot = val;
                }
                return StepControl::Next;
            }
            "wasm_memory_size" => {
                return write_out(self, u64::from(self.wasm_memory_pages));
            }
            "wasm_memory_grow" => {
                let delta = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let old = self.wasm_memory_pages;
                let limit = self.wasm_memory_max_pages.unwrap_or(65_536).min(65_536);
                let ret = if let Some(new_pages) = old.checked_add(delta)
                    && new_pages <= limit
                {
                    self.wasm_memory_pages = new_pages;
                    u64::from(old)
                } else {
                    u64::from(u32::MAX)
                };
                return write_out(self, ret);
            }
            "wasm_memory_copy" => {
                let dst = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as u64;
                let src = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as u64;
                let len = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as usize;
                if let Err(stop) = self.wasm_check_bounds(src, len) {
                    return StepControl::Stop(stop);
                }
                if let Err(stop) = self.wasm_check_bounds(dst, len) {
                    return StepControl::Stop(stop);
                }
                if len > 0 {
                    let bytes = self.read_memory(src, len);
                    self.write_memory(dst, &bytes);
                }
                return StepControl::Next;
            }
            "wasm_memory_fill" => {
                let dst = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as u64;
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u8;
                let len = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32 as usize;
                if let Err(stop) = self.wasm_check_bounds(dst, len) {
                    return StepControl::Stop(stop);
                }
                if len > 0 {
                    self.write_memory(dst, &vec![val; len.min(16 * 1024 * 1024)]);
                }
                return StepControl::Next;
            }
            "wasm_i32_clz" | "wasm_i32_ctz" | "wasm_i32_popcnt" => {
                let v = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let r = match op_name {
                    "wasm_i32_clz" => v.leading_zeros(),
                    "wasm_i32_ctz" => v.trailing_zeros(),
                    _ => v.count_ones(),
                };
                return write_out(self, u64::from(r));
            }
            "wasm_i64_clz" | "wasm_i64_ctz" | "wasm_i64_popcnt" => {
                let v = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                let r = match op_name {
                    "wasm_i64_clz" => u64::from(v.leading_zeros()),
                    "wasm_i64_ctz" => u64::from(v.trailing_zeros()),
                    _ => u64::from(v.count_ones()),
                };
                return write_out(self, r);
            }
            "wasm_i32_rotl" | "wasm_i32_rotr" => {
                let a = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let b = insn
                    .inputs
                    .get(1)
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let r = if op_name == "wasm_i32_rotl" {
                    a.rotate_left(b)
                } else {
                    a.rotate_right(b)
                };
                return write_out(self, u64::from(r));
            }
            "wasm_i64_rotl" | "wasm_i64_rotr" => {
                let a = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                let b = insn
                    .inputs
                    .get(1)
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                let r = if op_name == "wasm_i64_rotl" {
                    a.rotate_left(b)
                } else {
                    a.rotate_right(b)
                };
                return write_out(self, r);
            }
            "wasm_ref_is_null" => {
                let v = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                return write_out(self, u64::from(v == u64::MAX));
            }
            "wasm_f32_abs" | "wasm_f32_neg" | "wasm_f32_ceil" | "wasm_f32_floor"
            | "wasm_f32_trunc" | "wasm_f32_nearest" | "wasm_f32_sqrt" => {
                let f = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let r = match op_name {
                    "wasm_f32_abs" => f.abs(),
                    "wasm_f32_neg" => -f,
                    "wasm_f32_ceil" => f.ceil(),
                    "wasm_f32_floor" => f.floor(),
                    "wasm_f32_trunc" => f.trunc(),
                    "wasm_f32_nearest" => f.round_ties_even(),
                    _ => f.sqrt(),
                };
                return write_out(self, u64::from(r.to_bits()));
            }
            "wasm_f64_abs" | "wasm_f64_neg" | "wasm_f64_ceil" | "wasm_f64_floor"
            | "wasm_f64_trunc" | "wasm_f64_nearest" | "wasm_f64_sqrt" => {
                let f = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let r = match op_name {
                    "wasm_f64_abs" => f.abs(),
                    "wasm_f64_neg" => -f,
                    "wasm_f64_ceil" => f.ceil(),
                    "wasm_f64_floor" => f.floor(),
                    "wasm_f64_trunc" => f.trunc(),
                    "wasm_f64_nearest" => f.round_ties_even(),
                    _ => f.sqrt(),
                };
                return write_out(self, r.to_bits());
            }
            "wasm_f32_demote_f64" => {
                let f = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                ) as f32;
                return write_out(self, u64::from(f.to_bits()));
            }
            "wasm_f64_promote_f32" => {
                let d = f64::from(f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                ));
                return write_out(self, d.to_bits());
            }
            "wasm_f32_min" | "wasm_f32_max" | "wasm_f32_copysign" => {
                let a = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let b = f32::from_bits(
                    insn.inputs
                        .get(1)
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let r = match op_name {
                    "wasm_f32_min" => {
                        if a.is_nan() || b.is_nan() {
                            f32::NAN
                        } else if a == 0.0 && b == 0.0 {
                            f32::from_bits(a.to_bits() | b.to_bits())
                        } else if a < b {
                            a
                        } else {
                            b
                        }
                    }
                    "wasm_f32_max" => {
                        if a.is_nan() || b.is_nan() {
                            f32::NAN
                        } else if a == 0.0 && b == 0.0 {
                            f32::from_bits(a.to_bits() & b.to_bits())
                        } else if a > b {
                            a
                        } else {
                            b
                        }
                    }
                    _ => a.copysign(b),
                };
                return write_out(self, u64::from(r.to_bits()));
            }
            "wasm_f64_min" | "wasm_f64_max" | "wasm_f64_copysign" => {
                let a = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let b = f64::from_bits(
                    insn.inputs
                        .get(1)
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let r = match op_name {
                    "wasm_f64_min" => {
                        if a.is_nan() || b.is_nan() {
                            f64::NAN
                        } else if a == 0.0 && b == 0.0 {
                            f64::from_bits(a.to_bits() | b.to_bits())
                        } else if a < b {
                            a
                        } else {
                            b
                        }
                    }
                    "wasm_f64_max" => {
                        if a.is_nan() || b.is_nan() {
                            f64::NAN
                        } else if a == 0.0 && b == 0.0 {
                            f64::from_bits(a.to_bits() & b.to_bits())
                        } else if a > b {
                            a
                        } else {
                            b
                        }
                    }
                    _ => a.copysign(b),
                };
                return write_out(self, r.to_bits());
            }
            "wasm_i32_trunc_sat_f32_s" => {
                let f = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let v = if f.is_nan() {
                    0i32
                } else if f >= 2_147_483_648.0f32 {
                    i32::MAX
                } else if f < -2_147_483_648.0f32 {
                    i32::MIN
                } else {
                    f as i32
                };
                return write_out(self, u64::from(v as u32));
            }
            "wasm_i32_trunc_sat_f32_u" => {
                let f = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let v = if f.is_nan() || f <= -1.0f32 {
                    0u32
                } else if f >= 4_294_967_296.0f32 {
                    u32::MAX
                } else {
                    f as u32
                };
                return write_out(self, u64::from(v));
            }
            "wasm_i32_trunc_sat_f64_s" => {
                let d = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let v = if d.is_nan() {
                    0i32
                } else if d >= 2_147_483_648.0 {
                    i32::MAX
                } else if d <= -2_147_483_649.0 {
                    i32::MIN
                } else {
                    d.trunc() as i32
                };
                return write_out(self, u64::from(v as u32));
            }
            "wasm_i32_trunc_sat_f64_u" => {
                let d = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let v = if d.is_nan() || d <= -1.0 {
                    0u32
                } else if d >= 4_294_967_296.0 {
                    u32::MAX
                } else {
                    d.trunc() as u32
                };
                return write_out(self, u64::from(v));
            }
            "wasm_i64_trunc_sat_f32_s" => {
                let f = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let v = if f.is_nan() {
                    0i64
                } else if f >= 9_223_372_036_854_775_808.0f32 {
                    i64::MAX
                } else if f < -9_223_372_036_854_775_808.0f32 {
                    i64::MIN
                } else {
                    f as i64
                };
                return write_out(self, v as u64);
            }
            "wasm_i64_trunc_sat_f32_u" => {
                let f = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let v = if f.is_nan() || f <= -1.0f32 {
                    0u64
                } else if f >= 18_446_744_073_709_551_616.0f32 {
                    u64::MAX
                } else {
                    f as u64
                };
                return write_out(self, v);
            }
            "wasm_i64_trunc_sat_f64_s" => {
                let d = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let v = if d.is_nan() {
                    0i64
                } else if d >= 9_223_372_036_854_775_808.0 {
                    i64::MAX
                } else if d < -9_223_372_036_854_775_808.0 {
                    i64::MIN
                } else {
                    d as i64
                };
                return write_out(self, v as u64);
            }
            "wasm_i64_trunc_sat_f64_u" => {
                let d = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let v = if d.is_nan() || d <= -1.0 {
                    0u64
                } else if d >= 18_446_744_073_709_551_616.0 {
                    u64::MAX
                } else {
                    d as u64
                };
                return write_out(self, v);
            }
            "double_to_bits" | "double_from_bits" => {
                let bits = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0);
                return write_out(self, bits);
            }
            "float_to_bits" | "float_from_bits" => {
                let bits = insn
                    .inputs
                    .first()
                    .and_then(|n| self.try_read_var(n).ok())
                    .unwrap_or(0) as u32;
                return write_out(self, u64::from(bits));
            }
            "wasm_f32_eq" | "wasm_f32_ne" | "wasm_f32_lt" | "wasm_f32_gt" | "wasm_f32_le"
            | "wasm_f32_ge" => {
                let a = f32::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let b = f32::from_bits(
                    insn.inputs
                        .get(1)
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0) as u32,
                );
                let c = match op_name {
                    "wasm_f32_eq" => a == b,
                    "wasm_f32_ne" => a != b,
                    "wasm_f32_lt" => a < b,
                    "wasm_f32_gt" => a > b,
                    "wasm_f32_le" => a <= b,
                    _ => a >= b,
                };
                return write_out(self, u64::from(c));
            }
            "wasm_f64_eq" | "wasm_f64_ne" | "wasm_f64_lt" | "wasm_f64_gt" | "wasm_f64_le"
            | "wasm_f64_ge" => {
                let a = f64::from_bits(
                    insn.inputs
                        .first()
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let b = f64::from_bits(
                    insn.inputs
                        .get(1)
                        .and_then(|n| self.try_read_var(n).ok())
                        .unwrap_or(0),
                );
                let c = match op_name {
                    "wasm_f64_eq" => a == b,
                    "wasm_f64_ne" => a != b,
                    "wasm_f64_lt" => a < b,
                    "wasm_f64_gt" => a > b,
                    "wasm_f64_le" => a <= b,
                    _ => a >= b,
                };
                return write_out(self, u64::from(c));
            }
            "wasm_throw" | "wasm_throw_ref" => {
                return StepControl::Stop(EmuStopReason::Halted(
                    "wasm trap: uncaught throw".into(),
                ));
            }
            "wasm_mem_load" => {
                let ea = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(4) as usize;
                let mem = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let bytes = match self.wasm_read_bytes(mem, ea, sz.min(8)) {
                    Ok(b) => b,
                    Err(stop) => return StepControl::Stop(stop),
                };
                let mut val = 0u64;
                for (i, &b) in bytes.iter().enumerate() {
                    val |= u64::from(b) << (i * 8);
                }
                return write_out(self, val);
            }
            "wasm_mem_store" => {
                let ea = insn
                    .inputs
                    .first()
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let val = insn
                    .inputs
                    .get(1)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0);
                let sz = insn
                    .inputs
                    .get(2)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(4) as usize;
                let mem = insn
                    .inputs
                    .get(3)
                    .and_then(|v| self.try_read_var(v).ok())
                    .unwrap_or(0) as u32;
                let raw = val.to_le_bytes();
                if let Err(stop) = self.wasm_write_bytes(mem, ea, &raw[..sz.min(8)]) {
                    return StepControl::Stop(stop);
                }
                return StepControl::Next;
            }
            s if s.starts_with("wasm_v128_")
                || s.starts_with("wasm_i8x16_")
                || s.starts_with("wasm_i16x8_")
                || s.starts_with("wasm_i32x4_")
                || s.starts_with("wasm_i64x2_")
                || s.starts_with("wasm_f32x4_")
                || s.starts_with("wasm_f64x2_") =>
            {
                return self.exec_wasm_simd_callother(insn, s);
            }
            "x86_rdtsc" | "x86_rdtscp" => {
                self.virtual_tsc = self.virtual_tsc.wrapping_add(self.virtual_tsc_step.max(1));
                self.anti_debug_virtualized_reads += 1;
                if insn.output.is_some() {
                    return write_out(self, self.virtual_tsc);
                }
                self.set_reg("rax", self.virtual_tsc & 0xFFFF_FFFF);
                self.set_reg("rdx", self.virtual_tsc >> 32);
                if op_name == "x86_rdtscp" {
                    self.set_reg("rcx", 0);
                }
                return StepControl::Next;
            }
            "x86_inbyte" | "x86_inword" | "x86_indword" => {
                return write_out(self, 0);
            }
            "x86_outbyte" | "x86_outword" | "x86_outdword" => {
                return StepControl::Next;
            }
            "bswap16" => {
                let val = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                return write_out(self, u64::from((val as u16).swap_bytes()));
            }
            "bswap32" => {
                let val = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                return write_out(self, u64::from((val as u32).swap_bytes()));
            }
            "bswap64" => {
                let val = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                return write_out(self, val.swap_bytes());
            }
            "bswap" => {
                let val = match insn.inputs.first() {
                    Some(v) => match self.try_read_var(v) {
                        Ok(val) => val,
                        Err(stop) => return StepControl::Stop(stop),
                    },
                    None => 0,
                };
                let sz = insn
                    .output
                    .as_ref()
                    .or(insn.inputs.first())
                    .map_or(4, |v| v.size);
                let out = match sz {
                    2 => u64::from((val as u16).swap_bytes()),
                    8 => val.swap_bytes(),
                    _ => u64::from((val as u32).swap_bytes()),
                };
                return write_out(self, out);
            }
            "x86_cpuid" => {
                let leaf = self.get_reg("rax") as u32;
                self.anti_debug_virtualized_reads += 1;
                match leaf {
                    0 => {
                        self.set_reg("rax", 1);
                        self.set_reg("rbx", 0x756e_6547); // "Genu"
                        self.set_reg("rdx", 0x4965_6e69); // "ineI"
                        self.set_reg("rcx", 0x6c65_746e); // "ntel"
                    }
                    1 => {
                        self.set_reg("rax", 0x0009_06E9);
                        self.set_reg("rbx", 0);
                        self.set_reg("rcx", 0x0000_0201); // hypervisor bit 31 clear
                        self.set_reg("rdx", 0x078B_FBFD);
                    }
                    _ => {
                        self.set_reg("rax", 0);
                        self.set_reg("rbx", 0);
                        self.set_reg("rcx", 0);
                        self.set_reg("rdx", 0);
                    }
                }
                return StepControl::Next;
            }
            "arm64_cntvct" => {
                self.virtual_tsc = self.virtual_tsc.wrapping_add(self.virtual_tsc_step.max(1));
                self.anti_debug_virtualized_reads += 1;
                return write_out(self, self.virtual_tsc);
            }
            "arm64_cntfrq" => {
                self.anti_debug_virtualized_reads += 1;
                return write_out(self, 24_000_000);
            }
            "x86_pushf" => {
                let sp_name = stack_register(self.architecture);
                let sz = insn
                    .inputs
                    .first()
                    .map_or(8, |v| v.offset as u16)
                    .clamp(4, 8);
                let arith = u64::from(zeus_ir::x86::architectural_status(
                    self.get_reg("x86_flags"),
                ));
                let mut rflags = arith | 0x0202;
                if self.x86_trap_flag {
                    rflags |= 0x0100;
                }
                if self.x86_direction_flag {
                    rflags |= 0x0400;
                }
                if self.x86_resume_flag {
                    rflags |= 0x1_0000;
                }
                let next_sp = self.get_reg(sp_name).wrapping_sub(u64::from(sz));
                self.set_reg(sp_name, next_sp);
                self.write_int(next_sp, rflags, sz);
                return StepControl::Next;
            }
            "x86_popf" => {
                let sp_name = stack_register(self.architecture);
                let sz = insn
                    .inputs
                    .first()
                    .map_or(8, |v| v.offset as u16)
                    .clamp(4, 8);
                let cur_sp = self.get_reg(sp_name);
                let popped = self.read_int(cur_sp, sz);
                self.set_reg(sp_name, cur_sp.wrapping_add(u64::from(sz)));
                self.x86_trap_flag = (popped & 0x0100) != 0;
                self.x86_direction_flag = (popped & 0x0400) != 0;
                self.x86_resume_flag = (popped & 0x1_0000) != 0;
                let cur_flags = self.get_reg("x86_flags");
                let prev_arith = zeus_ir::x86::architectural_status(cur_flags) & 0x08D5;
                let next_arith = (popped as u32) & 0x08D5;
                if let Some(updated) = zeus_ir::x86::edit_architectural_status(
                    cur_flags,
                    prev_arith | 2,
                    next_arith | 2,
                ) {
                    self.set_reg("x86_flags", updated);
                }
                return StepControl::Next;
            }
            "x86_syscall" | "arm64_svc" => {
                return StepControl::Next;
            }
            _ => {}
        }

        if op_name.starts_with("wasm_") {
            self.unlifted_steps += 1;
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "Unsupported WebAssembly p-code operation {op_name} at 0x{:x}",
                insn.address,
            )));
        }
        if matches!(
            self.architecture,
            Architecture::TriCore
                | Architecture::Rh850
                | Architecture::Hcs12
                | Architecture::C166
                | Architecture::Rx
                | Architecture::TiC28x
                | Architecture::GtmMcs
                | Architecture::Rl78
        ) {
            self.unlifted_steps += 1;
            return StepControl::Stop(EmuStopReason::Halted(format!(
                "Unsupported p-code operation {op_name} at 0x{:x}",
                insn.address,
            )));
        }
        if let Some(out) = &insn.output
            && out.size <= 8
            && let Err(stop) = self.try_write_var(out, 0)
        {
            return StepControl::Stop(stop);
        }
        StepControl::Next
    }
}
