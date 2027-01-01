use super::*;

impl ZirEmulator {
    pub fn write_memory(&mut self, address: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let unit = self.addr_unit();
        let has_banks = self
            .backing
            .as_ref()
            .is_some_and(|space| !space.banks().is_empty());
        if unit == 1
            && self.rh850_reservation.is_none()
            && self.architecture != Architecture::TriCore
            && !has_banks
        {
            self.ram_overlay.write_slice(address, bytes, true);
            if self.track_wx_unpack && !self.wx_executed_written.is_empty() {
                let start = address;
                let end = address.saturating_add(bytes.len() as u64 - 1);
                if let (Some(&lo), Some(&hi)) = (
                    self.wx_executed_written.first(),
                    self.wx_executed_written.last(),
                ) && start <= hi
                    && end >= lo
                {
                    let to_remove: Vec<u64> = self
                        .wx_executed_written
                        .range(start..=end)
                        .copied()
                        .collect();
                    for key in to_remove {
                        self.wx_executed_written.remove(&key);
                    }
                }
            }
            if self.track_wx_unpack && !self.wx_entry_pcs.is_empty() {
                let start = address;
                let end = address.saturating_add(bytes.len() as u64 - 1);
                if let (Some(&lo), Some(&hi)) =
                    (self.wx_entry_pcs.first(), self.wx_entry_pcs.last())
                    && start <= hi
                    && end >= lo
                {
                    let to_remove: Vec<u64> =
                        self.wx_entry_pcs.range(start..=end).copied().collect();
                    for key in to_remove {
                        self.wx_entry_pcs.remove(&key);
                    }
                }
            }
            self.code_epoch = self.code_epoch.wrapping_add(1);
            return;
        }
        let mut wrote_ram = false;
        for (i, &b) in bytes.iter().enumerate() {
            let i_u64 = i as u64;
            let addr = address.wrapping_add(i_u64);
            if unit == 1
                && self
                    .rh850_reservation
                    .is_some_and(|word| (word ^ addr as u32) >> 5 == 0)
            {
                self.rh850_reservation = None;
            }
            if unit == 1 && self.try_mmio_bank_switch(addr, b) {
                continue;
            }
            let key = if unit == 1 {
                self.backing
                    .as_ref()
                    .map_or(addr, |space| space.tricore_data_address(addr))
            } else {
                address.wrapping_mul(unit).wrapping_add(i_u64)
            };
            self.ram_overlay.insert_written(key, b);
            if self.track_wx_unpack {
                self.wx_executed_written.remove(&key);
                self.wx_entry_pcs.remove(&key);
            }
            wrote_ram = true;
        }
        if wrote_ram {
            self.code_epoch = self.code_epoch.wrapping_add(1);
        }
    }

    pub(super) fn try_mmio_bank_switch(&mut self, address: u64, value: u8) -> bool {
        let Some(space) = self.backing.as_ref() else {
            return false;
        };
        if space.banks().is_empty() {
            return false;
        }
        let target: Option<(u64, u16)> =
            space.banks().iter().find_map(|bank| match bank.controller {
                BankController::GbMbc1 if (0x2000..=0x3FFF).contains(&address) => {
                    let id = u16::from(value & 0x1F).max(1);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                BankController::GbMbc3 if (0x2000..=0x3FFF).contains(&address) => {
                    let id = u16::from(value & 0x7F).max(1);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                BankController::GbMbc5 if (0x2000..=0x2FFF).contains(&address) => {
                    let id = u16::from(value);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                BankController::NesUxRom if (0x8000..=0xFFFF).contains(&address) => {
                    let id = u16::from(value & 0x0F);
                    (bank.id == id).then_some((bank.virtual_base, id))
                }
                _ => None,
            });
        if let Some((vbase, id)) = target {
            let _ = self.switch_bank(vbase, id);
            return true;
        }
        false
    }

    /// Seed initial memory without marking bytes as emulator-written outputs.
    pub fn seed_memory(&mut self, address: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let unit = self.addr_unit();
        if unit == 1 {
            self.ram_overlay.write_slice(address, bytes, false);
            return;
        }
        for (i, &b) in bytes.iter().enumerate() {
            let key = address.wrapping_mul(unit).wrapping_add(i as u64);
            self.ram_overlay.insert(key, b);
        }
    }

    pub(crate) fn seed_synthetic_ro(&mut self, address: u64, bytes: &[u8]) {
        let unit = self.addr_unit();
        for (i, &b) in bytes.iter().enumerate() {
            self.synthetic_ro_ram
                .insert(address.wrapping_mul(unit).wrapping_add(i as u64), b);
        }
    }

    pub fn read_byte(&self, address: u64) -> u8 {
        self.read_byte_at_offset(address, 0, true)
    }

    pub(super) fn read_byte_at_offset(&self, address: u64, byte_off: u64, data: bool) -> u8 {
        let unit = self.addr_unit();
        let backing_address = if unit == 1 {
            let effective = address.wrapping_add(byte_off);
            if data {
                self.backing
                    .as_ref()
                    .map_or(effective, |space| space.tricore_data_address(effective))
            } else {
                effective
            }
        } else {
            address.wrapping_mul(unit).wrapping_add(byte_off)
        };
        if let Some(b) = self.ram_overlay.get(backing_address) {
            return b;
        }
        if let Some(frozen) = &self.cow_frozen_ram
            && let Some(b) = frozen.get(backing_address)
        {
            return b;
        }
        if let Some(&b) = self.synthetic_ro_ram.get(&backing_address) {
            return b;
        }
        let arch_addr = address.wrapping_add(byte_off / unit);
        let in_word = (byte_off % unit) as usize;
        let fetch_len = unit as usize;
        if let Some(space) = &self.backing
            && let Some(bytes) = if data {
                space.read_virtual(arch_addr, fetch_len)
            } else {
                space.read_virtual_without_ovc(arch_addr, fetch_len)
            }
            && let Some(&b) = bytes.get(in_word)
        {
            return b;
        }
        self.windows_modules
            .range(..=arch_addr)
            .next_back()
            .and_then(|(_, space)| space.read_virtual(arch_addr, fetch_len))
            .and_then(|bytes| bytes.get(in_word).copied())
            .unwrap_or(0)
    }

    pub fn read_memory_into(&self, address: u64, dst: &mut [u8]) {
        if dst.is_empty() {
            return;
        }
        let unit = self.addr_unit();
        if unit == 1 && self.architecture != Architecture::TriCore {
            if self.ram_overlay.try_read_slice(address, dst) {
                return;
            }
            if let Some(frozen) = &self.cow_frozen_ram
                && !self.ram_overlay.overlaps_any_present(address, dst.len())
                && frozen.try_read_slice(address, dst)
            {
                return;
            }
        }
        for (i, slot) in dst.iter_mut().enumerate() {
            *slot = self.read_byte_at_offset(address, i as u64, true);
        }
    }

    pub fn read_memory(&self, address: u64, len: usize) -> Vec<u8> {
        let mut out = vec![0u8; len];
        self.read_memory_into(address, &mut out);
        out
    }

    pub fn set_exec_code_ranges(&mut self, ranges: Vec<(u64, u64)>) {
        self.exec_code_ranges = ranges;
    }

    pub fn has_code_patch_in_range(&self, start: u64, end: u64) -> bool {
        !self.shadow_clean_addrs.is_empty()
            && self.shadow_clean_addrs.range(start..end).next().is_some()
    }

    /// Patch executable code in `ram_overlay` for instruction fetch while recording the original
    /// addresses in `shadow_clean_addrs` so `.text` anti-tamper reads can be served pristine bytes.
    pub fn apply_code_patch(&mut self, address: u64, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        let unit = self.addr_unit();
        if unit == 1 {
            self.ram_overlay.write_slice(address, bytes, false);
            for i in 0..bytes.len() {
                self.shadow_clean_addrs
                    .insert(address.wrapping_add(i as u64));
            }
        } else {
            for (i, &b) in bytes.iter().enumerate() {
                let key = address.wrapping_mul(unit).wrapping_add(i as u64);
                self.ram_overlay.insert(key, b);
                self.shadow_clean_addrs.insert(key);
            }
        }
        self.code_epoch = self.code_epoch.wrapping_add(1);
    }

    pub fn read_code_byte(&self, address: u64) -> u8 {
        self.read_byte_at_offset(address, 0, false)
    }

    pub fn read_code_memory(&self, address: u64, len: usize) -> Vec<u8> {
        (0..len)
            .map(|i| self.read_byte_at_offset(address, i as u64, false))
            .collect()
    }

    pub(super) fn read_backing_byte(&self, address: u64) -> u8 {
        let unit = self.addr_unit();
        let key = address.wrapping_mul(unit);
        if let Some(&b) = self.synthetic_ro_ram.get(&key) {
            return b;
        }
        if let Some(space) = &self.backing
            && let Some(bytes) = space.read_virtual(address, 1)
            && let Some(&b) = bytes.first()
        {
            return b;
        }
        self.windows_modules
            .range(..=address)
            .next_back()
            .and_then(|(_, space)| space.read_virtual(address, 1))
            .and_then(|bytes| bytes.first().copied())
            .unwrap_or(0)
    }

    pub(super) fn read_data_byte(&mut self, address: u64) -> u8 {
        let in_exec = self
            .exec_code_ranges
            .iter()
            .copied()
            .any(|(s, e)| address >= s && address < e);
        if in_exec {
            let page = address & !0xFFF;
            let off = (address & 0xFFF) as usize;
            let word = off >> 6;
            let bit = 1u64 << (off & 63);
            let reader_pc = self.cpu.pc;

            let shadow_hit = self.shadow_clean_read_enabled
                && (self.shadow_clean_addrs.contains(&address)
                    || (self.ram_overlay.contains_key(address)
                        && !self.ram_overlay.is_written(address)));

            // During W^X unpacking, normal decompression and merged-section (`.text`+`.data`)
            // reads are NOT anti-tamper checks when no shadow-clean overlay or code patch exists.
            let should_check_anti_tamper =
                shadow_hit || self.shadow_clean_addrs.contains(&address) || !self.track_wx_unpack;

            if should_check_anti_tamper {
                let entry = self
                    .code_read_pages
                    .entry(page)
                    .or_insert_with(|| CodeReadPage {
                        first_pc: reader_pc,
                        bitmap: Box::new([0u64; 64]),
                        distinct_count: 0,
                        min_off: off as u16,
                        max_off: off as u16,
                        detection_idx: None,
                    });
                if (entry.bitmap[word] & bit) == 0 {
                    entry.bitmap[word] |= bit;
                    entry.distinct_count += 1;
                    let off_u16 = off as u16;
                    if off_u16 < entry.min_off {
                        entry.min_off = off_u16;
                    }
                    if off_u16 > entry.max_off {
                        entry.max_off = off_u16;
                    }
                }
                let distinct_count = entry.distinct_count;
                let first_pc = entry.first_pc;
                let min_addr = page.saturating_add(u64::from(entry.min_off));
                let max_addr = page.saturating_add(u64::from(entry.max_off).saturating_add(1));

                if distinct_count >= 8 || shadow_hit {
                    if let Some(idx) = entry.detection_idx {
                        let det = &mut self.anti_tamper_detections[idx];
                        det.range_start = det.range_start.min(min_addr);
                        det.range_end = det.range_end.max(max_addr);
                        det.bytes_read = distinct_count;
                        if shadow_hit {
                            det.shadow_bytes_served = det.shadow_bytes_served.saturating_add(1);
                        }
                    } else {
                        let idx = self.anti_tamper_detections.len();
                        entry.detection_idx = Some(idx);
                        self.anti_tamper_detections
                            .push(crate::unpack::AntiTamperDetection {
                                pc: first_pc,
                                range_start: min_addr,
                                range_end: max_addr,
                                bytes_read: distinct_count,
                                shadow_bytes_served: u64::from(shadow_hit),
                            });
                    }
                }
            }

            if shadow_hit {
                self.shadow_clean_reads_served = self.shadow_clean_reads_served.saturating_add(1);
                return self.read_backing_byte(address);
            }
        }
        self.read_byte(address)
    }

    pub(super) fn read_data_byte_at_offset(&mut self, address: u64, byte_off: u64) -> u8 {
        if self.addr_unit() == 1 {
            self.read_data_byte(address.wrapping_add(byte_off))
        } else {
            self.read_byte_at_offset(address, byte_off, true)
        }
    }

    pub(super) fn read_data_int(&mut self, address: u64, size: u16) -> u64 {
        let len = (size as usize).clamp(1, 8);
        let mut raw = [0u8; 8];
        for (i, slot) in raw[..len].iter_mut().enumerate() {
            *slot = self.read_data_byte_at_offset(address, i as u64);
        }
        let mut buf = [0u8; 8];
        match self.endian {
            Endian::Little => {
                buf[..len].copy_from_slice(&raw[..len]);
                u64::from_le_bytes(buf)
            }
            Endian::Big => {
                buf[8 - len..].copy_from_slice(&raw[..len]);
                u64::from_be_bytes(buf)
            }
        }
    }

    pub(super) fn read_data_words_vec(&mut self, address: u64, len: usize) -> [u64; 8] {
        let mut out = [0u64; 8];
        let capped = len.min(64);
        let bytes: Vec<u8> = (0..capped)
            .map(|i| self.read_data_byte_at_offset(address, i as u64))
            .collect();
        for (word_idx, chunk) in bytes.chunks(8).enumerate() {
            let mut buf = [0u8; 8];
            match self.endian {
                Endian::Little => {
                    buf[..chunk.len()].copy_from_slice(chunk);
                    out[word_idx] = u64::from_le_bytes(buf);
                }
                Endian::Big => {
                    buf[8 - chunk.len()..].copy_from_slice(chunk);
                    out[word_idx] = u64::from_be_bytes(buf);
                }
            }
        }
        out
    }

    pub(super) fn record_exception_transition(
        &mut self,
        fault_pc: u64,
        resume_pc: u64,
        handler_pc: u64,
        fault_kind: &str,
        signal_or_code: u32,
        pre_regs: &BTreeMap<String, u64>,
    ) {
        if !self.record_exception_cfg {
            return;
        }
        let mut reg_mutations = Vec::new();
        let mut inferred_reg_ops = Vec::new();
        let sp_name = stack_register(self.architecture);
        for (reg, &post_v) in &self.cpu.registers {
            if reg == sp_name || reg == "nzcv" || reg == "x86_flags" || reg == "pc" || reg == "rip"
            {
                continue;
            }
            let pre_v = pre_regs.get(reg).copied().unwrap_or(0);
            if pre_v != post_v {
                reg_mutations.push((reg.clone(), pre_v, post_v));
                let op = if post_v <= 0x10000 && pre_v > 0x10000 {
                    zeus_ir::deobf::ExceptionRegMutation::SetConst {
                        reg: reg.clone(),
                        value: post_v,
                    }
                } else {
                    let delta = post_v.wrapping_sub(pre_v);
                    let xmask = post_v ^ pre_v;
                    if pre_v != 0 && xmask <= 0xFFFF {
                        zeus_ir::deobf::ExceptionRegMutation::XorConst {
                            reg: reg.clone(),
                            mask: xmask,
                        }
                    } else if pre_v != 0 && (delta <= 0xFFFF || delta.wrapping_neg() <= 0xFFFF) {
                        zeus_ir::deobf::ExceptionRegMutation::AddConst {
                            reg: reg.clone(),
                            delta,
                        }
                    } else {
                        zeus_ir::deobf::ExceptionRegMutation::SetConst {
                            reg: reg.clone(),
                            value: post_v,
                        }
                    }
                };
                inferred_reg_ops.push(op);
            }
        }
        let mut pre_regs_sample = BTreeMap::new();
        for (r, &v) in pre_regs {
            if r != sp_name && r != "nzcv" && r != "x86_flags" {
                pre_regs_sample.insert(r.clone(), v);
            }
        }
        self.exception_cfg_edges
            .push(zeus_ir::deobf::ExceptionCfgEdge {
                fault_pc,
                resume_pc,
                handler_pc,
                fault_kind: fault_kind.to_owned(),
                signal_or_code,
                reg_mutations,
                inferred_reg_ops,
                pre_regs_sample,
            });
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

    pub fn has_call_stub(&self, target: u64) -> bool {
        self.call_stubs.contains_key(&target)
    }

    /// Record a fatal check/abort stop from inside a call stub.
    pub fn trigger_check_fail(&mut self, function: impl Into<String>, address: u64) {
        self.chk_fail = Some(ChkFail {
            function: function.into(),
            address,
        });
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

    pub fn set_step_count(&mut self, step: u64) {
        self.step_count = step;
    }

    pub fn snapshot(&self, block_id: usize, insn_idx: usize) -> EmuSnapshot {
        EmuSnapshot {
            cpu: self.cpu.clone(),
            temps: self.temps.clone(),
            ram_overlay: self.ram_overlay.to_btree(),
            mmio: self.mmio.clone(),
            step_count: self.step_count,
            block_id,
            insn_idx,
            entry_sp: self.entry_sp,
            register_high_halves: self.register_high_halves.clone(),
            temp_high_halves: self.temp_high_halves.clone(),
            register_upper_lanes: self.register_upper_lanes.clone(),
            temp_upper_lanes: self.temp_upper_lanes.clone(),
        }
    }

    pub fn restore(&mut self, snap: &EmuSnapshot) {
        self.cpu = snap.cpu.clone();
        self.temps = snap.temps.clone();
        self.register_high_halves = snap.register_high_halves.clone();
        self.temp_high_halves = snap.temp_high_halves.clone();
        self.register_upper_lanes = snap.register_upper_lanes.clone();
        self.temp_upper_lanes = snap.temp_upper_lanes.clone();
        self.ram_overlay = PagedMemory::from_btree(&snap.ram_overlay);
        self.mmio.clone_from(&snap.mmio);
        self.step_count = snap.step_count;
        self.entry_sp = snap
            .entry_sp
            .or_else(|| (snap.step_count != 0).then_some(self.stack_base));
    }

    /// Capture an O(dirty_pages) dirty-page emulator snapshot without copying untouched 4 KiB pages.
    pub fn snapshot_fast(&mut self, block_id: usize, insn_idx: usize) -> FastEmuSnapshot {
        FastEmuSnapshot {
            cpu: self.cpu.clone(),
            temps: self.temps.clone(),
            dirty_ram: self.ram_overlay.snapshot_dirty(),
            cow_frozen_ram: self.cow_frozen_ram.clone(),
            mmio: self.mmio.clone(),
            step_count: self.step_count,
            block_id,
            insn_idx,
            entry_sp: self.entry_sp,
            register_high_halves: self.register_high_halves.clone(),
            temp_high_halves: self.temp_high_halves.clone(),
            register_upper_lanes: self.register_upper_lanes.clone(),
            temp_upper_lanes: self.temp_upper_lanes.clone(),
        }
    }

    /// Restore emulator state from a `FastEmuSnapshot` in O(dirty_pages).
    pub fn restore_fast(&mut self, snap: &FastEmuSnapshot) {
        self.cpu = snap.cpu.clone();
        self.temps = snap.temps.clone();
        self.register_high_halves = snap.register_high_halves.clone();
        self.temp_high_halves = snap.temp_high_halves.clone();
        self.register_upper_lanes = snap.register_upper_lanes.clone();
        self.temp_upper_lanes = snap.temp_upper_lanes.clone();
        self.ram_overlay.restore_dirty(&snap.dirty_ram);
        self.cow_frozen_ram = snap.cow_frozen_ram.clone();
        self.mmio.clone_from(&snap.mmio);
        self.step_count = snap.step_count;
        self.entry_sp = snap
            .entry_sp
            .or_else(|| (snap.step_count != 0).then_some(self.stack_base));
    }

    /// Freeze current RAM state into an `Arc`-shared CoW page base for O(1) fuzzing resets.
    pub fn freeze_cow_snapshot(&mut self) -> CowEmuSnapshot {
        let merged = self
            .ram_overlay
            .merge_into_frozen(self.cow_frozen_ram.as_deref());
        let frozen = Arc::new(merged);
        self.cow_frozen_ram = Some(frozen.clone());
        self.ram_overlay.clear();
        CowEmuSnapshot {
            cpu: self.cpu.clone(),
            temps: self.temps.clone(),
            frozen_ram: frozen,
            mmio: self.mmio.clone(),
            step_count: self.step_count,
            entry_sp: self.entry_sp,
            register_high_halves: self.register_high_halves.clone(),
            temp_high_halves: self.temp_high_halves.clone(),
            register_upper_lanes: self.register_upper_lanes.clone(),
            temp_upper_lanes: self.temp_upper_lanes.clone(),
            tricore_csfr: self.tricore_csfr.clone(),
            arm_cp15: self.arm_cp15.clone(),
        }
    }

    /// Restore emulator state from a `CowEmuSnapshot` in O(dirty_pages).
    pub fn restore_cow_snapshot(&mut self, snap: &CowEmuSnapshot, next_fuzz_input: &[u8]) {
        self.cpu = snap.cpu.clone();
        self.temps = snap.temps.clone();
        self.register_high_halves = snap.register_high_halves.clone();
        self.temp_high_halves = snap.temp_high_halves.clone();
        self.register_upper_lanes = snap.register_upper_lanes.clone();
        self.temp_upper_lanes = snap.temp_upper_lanes.clone();
        self.tricore_csfr = snap.tricore_csfr.clone();
        self.arm_cp15 = snap.arm_cp15.clone();
        self.ram_overlay.clear();
        self.cow_frozen_ram = Some(snap.frozen_ram.clone());
        self.mmio.clone_from(&snap.mmio);
        self.step_count = snap.step_count;
        self.entry_sp = snap.entry_sp;
        self.recorded_faults.clear();
        self.shadow_call_stack.clear();
        self.trace.clear();
        self.detailed_events.clear();
        self.trace_temp_regs.clear();
        self.trace_temp_reads.clear();
        self.trace_last_pc = None;
        self.indirect_observations.clear();
        if let Some(engine) = self.mmio_engine.as_mut() {
            engine.reset_iteration_state(next_fuzz_input);
        }
    }

    pub(super) fn match_hw_exec_bp(&self, pc: u64) -> u64 {
        let mut hits = 0u64;
        for (i, &dr) in self.x86_dr.iter().enumerate() {
            let enabled = (self.x86_dr7 >> (i * 2)) & 3 != 0;
            let rw = (self.x86_dr7 >> (16 + i * 4)) & 3;
            if enabled && rw == 0 && dr == pc {
                hits |= 1 << i;
            }
        }
        hits
    }

    pub(super) fn record_hw_data_bp(&mut self, addr: u64, len: usize, is_write: bool) {
        if len == 0 || self.x86_dr7 & 0xff == 0 {
            return;
        }
        for (i, &dr) in self.x86_dr.iter().enumerate() {
            let enabled = (self.x86_dr7 >> (i * 2)) & 3 != 0;
            if !enabled {
                continue;
            }
            let rw = (self.x86_dr7 >> (16 + i * 4)) & 3;
            let matched_rw = match rw {
                1 => is_write,
                3 => true,
                _ => false,
            };
            if !matched_rw {
                continue;
            }
            let bp_len = match (self.x86_dr7 >> (18 + i * 4)) & 3 {
                0 => 1u64,
                1 => 2,
                2 => 8,
                _ => 4,
            };
            let bp_start = dr & !(bp_len - 1);
            let Some(bp_end) = bp_start.checked_add(bp_len) else {
                continue;
            };
            if addr < bp_end && addr.saturating_add(len as u64) > bp_start {
                self.pending_dr6_hits |= 1 << i;
            }
        }
    }

    fn low_va_backing_allows(
        &self,
        address: u64,
        len: usize,
        access: windows_seh::WinAccess,
    ) -> bool {
        let Some(end) = address.checked_add(len.max(1) as u64) else {
            return false;
        };
        let Some(seg) = self.backing.as_ref().and_then(|s| s.segment_at(address)) else {
            return false;
        };
        if seg.size == 0
            || seg.name == "__PAGEZERO"
            || seg.group == "__PAGEZERO"
            || address < seg.base
            || end > seg.end()
        {
            return false;
        }
        match access {
            windows_seh::WinAccess::Execute => seg.permissions.execute,
            windows_seh::WinAccess::Read => address != 0 && seg.base > 0,
            windows_seh::WinAccess::Write => address != 0 && seg.base > 0 && seg.permissions.write,
        }
    }

    pub(super) fn is_strict_address_mapped(&self, address: u64, len: usize) -> bool {
        if address < 0x1000 {
            return self.low_va_backing_allows(address, len, windows_seh::WinAccess::Read);
        }
        let end = address.saturating_add(len.max(1) as u64);
        if self
            .win_extra_rw
            .iter()
            .any(|r| address >= r.start && end <= r.end)
        {
            return true;
        }
        let stack = self.stack_window();
        if stack.contains(&address) && stack.contains(&end.saturating_sub(1)) {
            return true;
        }
        if self
            .backing
            .as_ref()
            .is_some_and(|s| s.segment_at(address).is_some())
        {
            return true;
        }
        self.ram_overlay.overlaps_any_present(address, len.max(1))
    }

    pub(super) fn check_win_access(
        &mut self,
        address: u64,
        len: usize,
        access: windows_seh::WinAccess,
    ) -> Result<(), EmuStopReason> {
        if self.strict_memory_bounds
            && address < 0x1000
            && !self.low_va_backing_allows(address, len, access)
        {
            return Err(EmuStopReason::Halted(format!(
                "Null-page memory access at 0x{address:X}"
            )));
        }
        if let Some(memory) = &self.win_memory {
            memory
                .check_access_and_track(address, len, access, self.stack_base, self.heap_cursor)
                .map_err(|fault| match fault {
                    windows_seh::WinMemoryFault::AccessViolation {
                        operation,
                        fault_address,
                    } => EmuStopReason::X86AccessViolation {
                        address: self.cpu.pc,
                        fault_address,
                        operation,
                    },
                    windows_seh::WinMemoryFault::GuardPage {
                        operation,
                        fault_address,
                    } => EmuStopReason::X86GuardPage {
                        address: self.cpu.pc,
                        fault_address,
                        operation,
                    },
                })?;
            match access {
                windows_seh::WinAccess::Read => self.record_hw_data_bp(address, len, false),
                windows_seh::WinAccess::Write => self.record_hw_data_bp(address, len, true),
                windows_seh::WinAccess::Execute => {}
            }
        } else if let Some(memory) = &self.posix_memory {
            let posix_access = match access {
                windows_seh::WinAccess::Read => posix_runtime::PosixAccess::Read,
                windows_seh::WinAccess::Write => posix_runtime::PosixAccess::Write,
                windows_seh::WinAccess::Execute => posix_runtime::PosixAccess::Execute,
            };
            memory
                .check_access(
                    address,
                    len,
                    posix_access,
                    self.stack_base,
                    self.heap_cursor,
                )
                .map_err(|fault| EmuStopReason::UnhandledPosixSignal {
                    signal: fault.signal,
                    code: fault.code,
                    address: self.cpu.pc,
                    fault_address: fault.fault_address,
                })?;
            if access == windows_seh::WinAccess::Write
                && memory.page_is_executable(address, self.stack_base, self.heap_cursor)
            {
                memory.mark_code_written(address, len);
            }
        } else if self.strict_memory_bounds
            && address >= 0x1000
            && !self.is_strict_address_mapped(address, len)
        {
            return Err(EmuStopReason::Halted(format!(
                "Unmapped memory access at 0x{address:X}"
            )));
        }
        Ok(())
    }

    pub(super) fn try_read_var(&mut self, node: &VarNode) -> Result<u64, EmuStopReason> {
        if !(self.ssa_mode && node.space == Space::Stack && node.version > 0) {
            match node.space {
                Space::Stack => {
                    let addr = self.stack_address(node.offset);
                    self.check_win_access(
                        addr,
                        usize::from(node.size),
                        windows_seh::WinAccess::Read,
                    )?;
                }
                Space::Ram => {
                    self.check_win_access(
                        node.offset,
                        usize::from(node.size),
                        windows_seh::WinAccess::Read,
                    )?;
                }
                _ => {}
            }
        }
        Ok(self.read_var(node))
    }

    pub(super) fn try_write_var(
        &mut self,
        node: &VarNode,
        value: u64,
    ) -> Result<(), EmuStopReason> {
        if !(self.ssa_mode && node.space == Space::Stack && node.version > 0) {
            match node.space {
                Space::Stack => {
                    let addr = self.stack_address(node.offset);
                    self.check_win_access(
                        addr,
                        usize::from(node.size),
                        windows_seh::WinAccess::Write,
                    )?;
                }
                Space::Ram => {
                    self.check_win_access(
                        node.offset,
                        usize::from(node.size),
                        windows_seh::WinAccess::Write,
                    )?;
                }
                _ => {}
            }
        }
        self.write_var(node, value);
        Ok(())
    }

    pub(super) fn try_write_vector_value(
        &mut self,
        node: &VarNode,
        value: u128,
    ) -> Result<(), EmuStopReason> {
        if node.size < 16 {
            return self.try_write_var(node, value as u64);
        }
        match node.space {
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.check_win_access(addr, 16, windows_seh::WinAccess::Write)?;
            }
            Space::Ram => {
                self.check_win_access(node.offset, 16, windows_seh::WinAccess::Write)?;
            }
            _ => {}
        }
        self.write_vector_value(node, value);
        Ok(())
    }

    pub(super) fn snapshot_ssa_live_in_reg(&mut self, node: &VarNode) {
        if !self.ssa_mode || node.space != Space::Register || node.version == 0 {
            return;
        }
        let key_tuple = (Space::Register, node.offset, 0);
        if self.ssa_values.contains_key(&key_tuple) && self.ssa_vec_values.contains_key(&key_tuple)
        {
            return;
        }
        let Some(name) = &node.name else {
            return;
        };
        let key = canonical_reg(self.architecture, name);
        let mut words = [0u64; 8];
        words[0] = if self.architecture == Architecture::Arm64 && key == "nzcv" {
            self.cpu
                .registers
                .get(&key)
                .copied()
                .unwrap_or(UNKNOWN_NZCV)
        } else {
            self.cpu.registers.get(&key).copied().unwrap_or(0)
        };
        words[1] = self.register_high_halves.get(&key).copied().unwrap_or(0);
        if let Some(upper) = self.register_upper_lanes.get(&key) {
            words[2..8].copy_from_slice(upper);
        }
        self.ssa_values.entry(key_tuple).or_insert(words[0]);
        self.ssa_vec_values.entry(key_tuple).or_insert(words);
    }

    pub(super) fn read_var(&self, node: &VarNode) -> u64 {
        if self.ssa_mode
            && node.is_ssa_trackable()
            && let Some(&val) = self
                .ssa_values
                .get(&(node.space, node.offset, node.version))
        {
            if node.version == 0 && matches!(node.name.as_deref(), Some("ah" | "bh" | "ch" | "dh"))
            {
                return (val >> 8) & 0xff;
            }
            return mask_size(val, node.size);
        }
        let raw = match node.space {
            Space::Constant => node.offset,
            Space::Temp => self.temps.get(&node.offset).copied().unwrap_or(0),
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.read_int(addr, node.size)
            }
            Space::Register => {
                let name = node.name.as_deref().unwrap_or("");
                if self.architecture == Architecture::Arm64 && name == "nzcv" {
                    self.cpu
                        .registers
                        .get(name)
                        .copied()
                        .unwrap_or(UNKNOWN_NZCV)
                } else {
                    self.eval_expr(name)
                }
            }
            Space::Ram => self.read_int(node.offset, node.size),
        };
        mask_size(raw, node.size)
    }

    pub(super) fn write_var(&mut self, node: &VarNode, value: u64) {
        self.snapshot_ssa_live_in_reg(node);
        let masked = mask_size(value, node.size);
        if self.ssa_mode && node.is_ssa_trackable() && node.version > 0 {
            self.ssa_values
                .insert((node.space, node.offset, node.version), masked);
        }
        match node.space {
            Space::Constant => {}
            Space::Temp => {
                self.temp_high_halves.remove(&node.offset);
                self.temp_upper_lanes.remove(&node.offset);
                self.temps.insert(node.offset, masked);
            }
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.write_int(addr, masked, node.size);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    if (self.architecture == Architecture::Hcs12 && key == "d")
                        || (self.architecture == Architecture::Rh850 && key == "r0")
                    {
                        self.set_reg(&key, masked);
                        return;
                    }
                    let arm_vector = self.architecture == Architecture::Arm64
                        && key
                            .strip_prefix('v')
                            .is_some_and(|n| n.parse::<u8>().is_ok());
                    if arm_vector {
                        if self.architecture == Architecture::Hexagon
                            && let Some((hi, lo)) = parse_hexagon_pair(&key)
                        {
                            self.set_reg(lo, value & 0xffff_ffff);
                            self.set_reg(hi, (value >> 32) & 0xffff_ffff);
                            return;
                        }
                        self.register_high_halves.remove(&key);
                        self.register_upper_lanes.remove(&key);
                        self.cpu.registers.insert(key, masked);
                    } else if node.size == 1 {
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

    pub(super) fn resolve_address(&self, node: &VarNode) -> u64 {
        if self.ssa_mode
            && node.space != Space::Stack
            && node.is_ssa_trackable()
            && let Some(&val) = self
                .ssa_values
                .get(&(node.space, node.offset, node.version))
        {
            return val;
        }
        match node.space {
            Space::Constant | Space::Ram => node.offset,
            Space::Stack => self.stack_address(node.offset),
            Space::Temp => self.temps.get(&node.offset).copied().unwrap_or(0),
            Space::Register => {
                let expr = node.name.as_deref().unwrap_or("");
                self.eval_expr(expr)
            }
        }
    }

    /// Evaluate simple register or memory address expressions such as:
    /// `"rdi"`, `"rdi + rcx"`, `"x0, x1"`, `"rdi + rcx*4 + 8"`, `"x0, #0x10"`.
    pub(super) fn eval_expr(&self, expr: &str) -> u64 {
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

    pub(super) fn eval_atom(&self, tok: &str) -> u64 {
        let cleaned = tok.trim().trim_start_matches('#');
        if cleaned.is_empty() || matches!(cleaned, "xzr" | "wzr" | "zero") {
            return 0;
        }
        if let Some(val) = immediate(cleaned) {
            return val;
        }
        self.get_reg(cleaned)
    }

    pub(super) fn read_int(&self, address: u64, size: u16) -> u64 {
        let len = (size as usize).clamp(1, 8);
        let mut bytes = [0u8; 8];
        self.read_memory_into(address, &mut bytes[..len]);
        let mut buf = [0u8; 8];
        match self.endian {
            Endian::Little => {
                buf[..len].copy_from_slice(&bytes[..len]);
                u64::from_le_bytes(buf)
            }
            Endian::Big => {
                buf[8 - len..].copy_from_slice(&bytes[..len]);
                u64::from_be_bytes(buf)
            }
        }
    }

    pub(super) fn write_int(&mut self, address: u64, value: u64, size: u16) {
        let len = (size as usize).clamp(1, 8);
        match self.endian {
            Endian::Little => {
                let raw = value.to_le_bytes();
                self.write_memory(address, &raw[..len]);
            }
            Endian::Big => {
                let raw = value.to_be_bytes();
                self.write_memory(address, &raw[8 - len..]);
            }
        }
    }

    pub(super) fn write_quad(&mut self, address: u64, value: u128) {
        self.write_memory(
            address,
            &match self.endian {
                Endian::Little => value.to_le_bytes(),
                Endian::Big => value.to_be_bytes(),
            },
        );
    }

    pub(super) fn read_vector_value(&self, node: &VarNode) -> u128 {
        if node.size < 16 {
            return u128::from(self.read_var(node));
        }
        if self.ssa_mode && node.is_ssa_trackable() {
            if let Some(words) = self
                .ssa_vec_values
                .get(&(node.space, node.offset, node.version))
            {
                return u128::from(words[0]) | (u128::from(words[1]) << 64);
            }
            if let Some(&val) = self
                .ssa_values
                .get(&(node.space, node.offset, node.version))
            {
                return u128::from(val);
            }
        }
        match node.space {
            Space::Stack => {
                let w = self.read_words_vec(self.stack_address(node.offset), 16);
                u128::from(w[0]) | (u128::from(w[1]) << 64)
            }
            Space::Ram => {
                let w = self.read_words_vec(node.offset, 16);
                u128::from(w[0]) | (u128::from(w[1]) << 64)
            }
            Space::Register => {
                let high = node
                    .name
                    .as_deref()
                    .map(|n| canonical_reg(self.architecture, n))
                    .and_then(|k| self.register_high_halves.get(&k).copied())
                    .unwrap_or(0);
                u128::from(self.read_var(node)) | (u128::from(high) << 64)
            }
            Space::Temp => {
                let high = self
                    .temp_high_halves
                    .get(&node.offset)
                    .copied()
                    .unwrap_or(0);
                u128::from(self.read_var(node)) | (u128::from(high) << 64)
            }
            Space::Constant => u128::from(node.offset),
        }
    }

    pub(super) fn write_vector_value(&mut self, node: &VarNode, value: u128) {
        if node.size < 16 {
            self.write_var(node, value as u64);
            return;
        }
        self.snapshot_ssa_live_in_reg(node);
        let high = (value >> 64) as u64;
        if self.ssa_mode && node.is_ssa_trackable() && node.version > 0 {
            let mut words = [0u64; 8];
            words[0] = value as u64;
            words[1] = high;
            self.ssa_vec_values
                .insert((node.space, node.offset, node.version), words);
            self.ssa_values
                .insert((node.space, node.offset, node.version), words[0]);
        }
        match node.space {
            Space::Stack => self.write_quad(self.stack_address(node.offset), value),
            Space::Ram => self.write_quad(node.offset, value),
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    self.cpu.registers.insert(key.clone(), value as u64);
                    self.register_high_halves.insert(key.clone(), high);
                    self.register_upper_lanes.remove(&key);
                }
            }
            Space::Temp => {
                self.temps.insert(node.offset, value as u64);
                self.temp_high_halves.insert(node.offset, high);
                self.temp_upper_lanes.remove(&node.offset);
            }
            Space::Constant => {}
        }
    }

    pub(super) fn try_read_vec512(&mut self, node: &VarNode) -> Result<[u64; 8], EmuStopReason> {
        let mut out = [0u64; 8];
        if node.size <= 8 {
            out[0] = self.try_read_var(node)?;
            return Ok(out);
        }
        let len = usize::from(node.size).min(64);
        if self.ssa_mode && node.is_ssa_trackable() {
            let word_count = len.div_ceil(8).min(8);
            if let Some(&words) = self
                .ssa_vec_values
                .get(&(node.space, node.offset, node.version))
            {
                let mut clipped = words;
                for slot in &mut clipped[word_count..] {
                    *slot = 0;
                }
                return Ok(clipped);
            }
            if let Some(&val) = self
                .ssa_values
                .get(&(node.space, node.offset, node.version))
            {
                let mut clipped = [0u64; 8];
                clipped[0] = val;
                return Ok(clipped);
            }
        }
        match node.space {
            Space::Constant => out[0] = node.offset,
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.check_win_access(addr, len, windows_seh::WinAccess::Read)?;
                out = self.read_words_vec(addr, len);
            }
            Space::Ram => {
                self.check_win_access(node.offset, len, windows_seh::WinAccess::Read)?;
                out = self.read_words_vec(node.offset, len);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    out[0] = self.cpu.registers.get(&key).copied().unwrap_or(0);
                    out[1] = self.register_high_halves.get(&key).copied().unwrap_or(0);
                    if let Some(upper) = self.register_upper_lanes.get(&key) {
                        out[2..8].copy_from_slice(upper);
                    }
                }
            }
            Space::Temp => {
                out[0] = self.temps.get(&node.offset).copied().unwrap_or(0);
                out[1] = self
                    .temp_high_halves
                    .get(&node.offset)
                    .copied()
                    .unwrap_or(0);
                if let Some(upper) = self.temp_upper_lanes.get(&node.offset) {
                    out[2..8].copy_from_slice(upper);
                }
            }
        }
        let word_count = len.div_ceil(8).min(8);
        for slot in &mut out[word_count..] {
            *slot = 0;
        }
        Ok(out)
    }

    pub(super) fn try_write_vec512(
        &mut self,
        node: &VarNode,
        words: [u64; 8],
    ) -> Result<(), EmuStopReason> {
        if node.size <= 8 {
            return self.try_write_var(node, words[0]);
        }
        self.snapshot_ssa_live_in_reg(node);
        let len = usize::from(node.size).min(64);
        let word_count = len.div_ceil(8).min(8);
        if self.ssa_mode && node.is_ssa_trackable() && node.version > 0 {
            let mut clipped = words;
            for slot in &mut clipped[word_count..] {
                *slot = 0;
            }
            self.ssa_vec_values
                .insert((node.space, node.offset, node.version), clipped);
            self.ssa_values
                .insert((node.space, node.offset, node.version), clipped[0]);
        }
        match node.space {
            Space::Constant => {}
            Space::Stack => {
                let addr = self.stack_address(node.offset);
                self.check_win_access(addr, len, windows_seh::WinAccess::Write)?;
                self.write_words_vec(addr, len, &words);
            }
            Space::Ram => {
                self.check_win_access(node.offset, len, windows_seh::WinAccess::Write)?;
                self.write_words_vec(node.offset, len, &words);
            }
            Space::Register => {
                if let Some(name) = &node.name {
                    let key = canonical_reg(self.architecture, name);
                    self.cpu.registers.insert(key.clone(), words[0]);
                    if len > 8 {
                        self.register_high_halves.insert(key.clone(), words[1]);
                    } else {
                        self.register_high_halves.remove(&key);
                    }
                    if len > 16 {
                        let mut upper = [0u64; 6];
                        let copy_len = word_count.saturating_sub(2).min(6);
                        upper[..copy_len].copy_from_slice(&words[2..2 + copy_len]);
                        self.register_upper_lanes.insert(key, upper);
                    } else {
                        self.register_upper_lanes.remove(&key);
                    }
                }
            }
            Space::Temp => {
                self.temps.insert(node.offset, words[0]);
                if len > 8 {
                    self.temp_high_halves.insert(node.offset, words[1]);
                } else {
                    self.temp_high_halves.remove(&node.offset);
                }
                if len > 16 {
                    let mut upper = [0u64; 6];
                    let copy_len = word_count.saturating_sub(2).min(6);
                    upper[..copy_len].copy_from_slice(&words[2..2 + copy_len]);
                    self.temp_upper_lanes.insert(node.offset, upper);
                } else {
                    self.temp_upper_lanes.remove(&node.offset);
                }
            }
        }
        Ok(())
    }

    pub(super) fn read_words_vec(&self, address: u64, len: usize) -> [u64; 8] {
        let mut out = [0u64; 8];
        let capped = len.min(64);
        let bytes = self.read_memory(address, capped);
        for (word_idx, chunk) in bytes.chunks(8).enumerate() {
            let mut buf = [0u8; 8];
            match self.endian {
                Endian::Little => {
                    buf[..chunk.len()].copy_from_slice(chunk);
                    out[word_idx] = u64::from_le_bytes(buf);
                }
                Endian::Big => {
                    buf[8 - chunk.len()..].copy_from_slice(chunk);
                    out[word_idx] = u64::from_be_bytes(buf);
                }
            }
        }
        out
    }

    pub(super) fn write_words_vec(&mut self, address: u64, len: usize, words: &[u64; 8]) {
        let capped = len.min(64);
        let mut bytes = Vec::with_capacity(capped);
        let mut remaining = capped;
        for &word in words {
            if remaining == 0 {
                break;
            }
            let take = remaining.min(8);
            match self.endian {
                Endian::Little => bytes.extend_from_slice(&word.to_le_bytes()[..take]),
                Endian::Big => bytes.extend_from_slice(&word.to_be_bytes()[8 - take..]),
            }
            remaining -= take;
        }
        self.write_memory(address, &bytes);
    }

    pub(super) fn sve_active_bytes(&self, raw_size: u16) -> u16 {
        if self.architecture == Architecture::Arm64 && raw_size == 64 {
            self.sve_vl_bytes
        } else {
            raw_size
        }
    }

    pub(super) fn update_sve_nzcv(&mut self, mask: u64, vec_bytes: u16, elem_bytes: u8) {
        let lanes = (usize::from(vec_bytes) / usize::from(elem_bytes.max(1))).clamp(1, 64);
        let valid_mask = if lanes == 64 {
            mask
        } else {
            mask & ((1u64 << lanes) - 1)
        };
        let n = (valid_mask & 1) != 0;
        let z = valid_mask == 0;
        let c = ((valid_mask >> (lanes - 1)) & 1) == 0;
        let nzcv = (u64::from(n) << 3) | (u64::from(z) << 2) | (u64::from(c) << 1);
        self.set_reg("nzcv", nzcv);
    }

    pub(super) fn stack_window(&self) -> std::ops::RangeInclusive<u64> {
        // A 64 KiB exclusion hides all ordinary data writes on a 16-bit MCU.
        let radius = match self.architecture {
            Architecture::Hcs12 | Architecture::C166 => 0x100,
            _ => 0x10_000,
        };
        self.stack_base.saturating_sub(radius)..=self.stack_base.saturating_add(radius)
    }

    pub fn extract_written_ranges(&self) -> Vec<(u64, Vec<u8>)> {
        self.ram_overlay
            .written_ranges_excluding(self.stack_window())
    }

    pub fn ram_overlay_snapshot(&self) -> BTreeMap<u64, u8> {
        self.ram_overlay.to_btree()
    }

    pub fn synthetic_win_exports_snapshot(&self) -> BTreeMap<u64, (String, String)> {
        self.synthetic_win_exports.clone()
    }

    pub(super) fn read_utf16le_cstring(&self, address: u64, max_chars: usize) -> String {
        let mut units = Vec::new();
        for i in 0..max_chars {
            let addr = address.wrapping_add((i * 2) as u64);
            let lo = self.read_byte(addr);
            let hi = self.read_byte(addr.wrapping_add(1));
            let u = u16::from_le_bytes([lo, hi]);
            if u == 0 {
                break;
            }
            units.push(u);
        }
        String::from_utf16_lossy(&units)
    }

    pub(super) fn alloc_synthetic_win_export(&mut self, library: &str, symbol: &str) -> u64 {
        let lib_lower = library.to_ascii_lowercase();
        if let Some((&existing_va, _)) = self
            .synthetic_win_exports
            .iter()
            .find(|(_, (l, s))| l.eq_ignore_ascii_case(&lib_lower) && s == symbol)
        {
            return existing_va;
        }
        let va = self.next_synth_export_va;
        self.next_synth_export_va = self.next_synth_export_va.wrapping_add(0x10);
        // Model well-known CRT global data exports (e.g. `_acmdln`, `_fmode`, `_environ`)
        // as real RW pointers instead of a `0xC3` code byte so CRT startup code does not
        // dereference `0xC3` during post-OEP initialization.
        let is_crt_lib = lib_lower == "msvcrt.dll"
            || lib_lower == "ucrtbase.dll"
            || lib_lower.starts_with("api-ms-win-crt-")
            || lib_lower.starts_with("msvcr");
        if is_crt_lib
            && matches!(
                symbol,
                "_acmdln"
                    | "_wcmdln"
                    | "_fmode"
                    | "_commode"
                    | "_environ"
                    | "_wenviron"
                    | "__argc"
                    | "__argv"
                    | "__wargv"
                    | "__initenv"
                    | "_iob"
                    | "_adjust_fdiv"
            )
        {
            let data_va = self.win_heap_cursor;
            self.win_heap_cursor = self.win_heap_cursor.saturating_add(0x100);
            let lo = data_va & !0xFFF;
            let hi = self.win_heap_cursor.next_multiple_of(0x1000);
            if !self
                .win_extra_rw
                .iter()
                .any(|r| r.start <= data_va && r.end >= data_va + 0x100)
            {
                self.win_extra_rw.push(lo..hi);
            }
            let str_va = data_va + 0x40;
            let ptr_arr_va = data_va + 0x20;
            match symbol {
                "_acmdln" => {
                    self.seed_memory(str_va, b"app.exe\0");
                    self.seed_memory(data_va, &str_va.to_le_bytes());
                }
                "_wcmdln" => {
                    let wide: Vec<u8> = "app.exe\0"
                        .encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    self.seed_memory(str_va, &wide);
                    self.seed_memory(data_va, &str_va.to_le_bytes());
                }
                "__argc" => {
                    self.seed_memory(data_va, &1u32.to_le_bytes());
                }
                "__argv" => {
                    self.seed_memory(str_va, b"app.exe\0");
                    self.seed_memory(ptr_arr_va, &str_va.to_le_bytes());
                    self.seed_memory(ptr_arr_va + 8, &0u64.to_le_bytes());
                    self.seed_memory(data_va, &ptr_arr_va.to_le_bytes());
                }
                "__wargv" => {
                    let wide: Vec<u8> = "app.exe\0"
                        .encode_utf16()
                        .flat_map(u16::to_le_bytes)
                        .collect();
                    self.seed_memory(str_va, &wide);
                    self.seed_memory(ptr_arr_va, &str_va.to_le_bytes());
                    self.seed_memory(ptr_arr_va + 8, &0u64.to_le_bytes());
                    self.seed_memory(data_va, &ptr_arr_va.to_le_bytes());
                }
                "_environ" | "_wenviron" | "__initenv" => {
                    self.seed_memory(ptr_arr_va, &0u64.to_le_bytes());
                    self.seed_memory(data_va, &ptr_arr_va.to_le_bytes());
                }
                _ => {
                    self.seed_memory(data_va, &[0u8; 0x60]);
                }
            }
            self.synthetic_win_exports
                .insert(data_va, (lib_lower, symbol.to_owned()));
            return data_va;
        }
        self.synthetic_ro_ram.insert(va, 0xC3); // ret
        self.synthetic_win_exports
            .insert(va, (lib_lower.clone(), symbol.to_owned()));
        if matches!(
            lib_lower.as_str(),
            "kernel32.dll" | "kernelbase.dll" | "ntdll.dll"
        ) {
            let model = match symbol {
                "VirtualAlloc" => Some(windows_seh::Import::VirtualAlloc),
                "VirtualProtect" => Some(windows_seh::Import::VirtualProtect),
                "VirtualFree" => Some(windows_seh::Import::VirtualFree),
                "LoadLibraryA" => Some(windows_seh::Import::LoadLibraryA),
                "LoadLibraryW" => Some(windows_seh::Import::LoadLibraryW),
                "GetModuleHandleA" => Some(windows_seh::Import::GetModuleHandleA),
                "GetModuleHandleW" => Some(windows_seh::Import::GetModuleHandleW),
                "GetProcAddress" => Some(windows_seh::Import::GetProcAddress),
                "IsDebuggerPresent" => Some(windows_seh::Import::IsDebuggerPresent),
                "CheckRemoteDebuggerPresent" => {
                    Some(windows_seh::Import::CheckRemoteDebuggerPresent)
                }
                "NtQueryInformationProcess" | "ZwQueryInformationProcess" => {
                    Some(windows_seh::Import::NtQueryInformationProcess)
                }
                "NtSetInformationThread" | "ZwSetInformationThread" => {
                    Some(windows_seh::Import::NtSetInformationThread)
                }
                "OutputDebugStringA" | "OutputDebugStringW" => {
                    Some(windows_seh::Import::OutputDebugString)
                }
                "TlsAlloc" | "FlsAlloc" => Some(windows_seh::Import::TlsAlloc),
                "TlsGetValue" | "FlsGetValue" => Some(windows_seh::Import::TlsGetValue),
                "TlsSetValue" | "FlsSetValue" => Some(windows_seh::Import::TlsSetValue),
                "TlsFree" | "FlsFree" => Some(windows_seh::Import::TlsFree),
                "GetProcessHeap" => Some(windows_seh::Import::GetProcessHeap),
                "HeapAlloc" | "RtlAllocateHeap" => Some(windows_seh::Import::HeapAlloc),
                "HeapFree" | "RtlFreeHeap" => Some(windows_seh::Import::HeapFree),
                "HeapReAlloc" | "RtlReAllocateHeap" => Some(windows_seh::Import::HeapReAlloc),
                "GetLastError" | "RtlGetLastWin32Error" => Some(windows_seh::Import::GetLastError),
                "SetLastError" | "RtlSetLastWin32Error" => Some(windows_seh::Import::SetLastError),
                "GetCurrentProcess" => Some(windows_seh::Import::GetCurrentProcess),
                "GetCurrentProcessId" => Some(windows_seh::Import::GetCurrentProcessId),
                "GetCurrentThreadId" => Some(windows_seh::Import::GetCurrentThreadId),
                "GetTickCount" => Some(windows_seh::Import::GetTickCount),
                "GetTickCount64" => Some(windows_seh::Import::GetTickCount64),
                "QueryPerformanceCounter" => Some(windows_seh::Import::QueryPerformanceCounter),
                "GetSystemTimeAsFileTime" => Some(windows_seh::Import::GetSystemTimeAsFileTime),
                "IsProcessorFeaturePresent" => Some(windows_seh::Import::IsProcessorFeaturePresent),
                "InitializeCriticalSection" | "InitializeCriticalSectionAndSpinCount" => {
                    Some(windows_seh::Import::InitializeCriticalSection)
                }
                "EnterCriticalSection" => Some(windows_seh::Import::EnterCriticalSection),
                "LeaveCriticalSection" => Some(windows_seh::Import::LeaveCriticalSection),
                "DeleteCriticalSection" => Some(windows_seh::Import::DeleteCriticalSection),
                "EncodePointer" | "RtlEncodePointer" => Some(windows_seh::Import::EncodePointer),
                "DecodePointer" | "RtlDecodePointer" => Some(windows_seh::Import::DecodePointer),
                "ExitProcess" => Some(windows_seh::Import::ExitProcess),
                _ => None,
            };
            if let Some(m) = model {
                self.synthetic_win_models.insert(va, m);
            }
        } else if is_crt_lib {
            let model = match symbol {
                "malloc" => Some(windows_seh::Import::CrtMalloc),
                "calloc" => Some(windows_seh::Import::CrtCalloc),
                "free" => Some(windows_seh::Import::CrtFree),
                "memcpy" | "memmove" => Some(windows_seh::Import::CrtMemcpy),
                "memset" => Some(windows_seh::Import::CrtMemset),
                "strlen" => Some(windows_seh::Import::CrtStrlen),
                _ => None,
            };
            if let Some(m) = model {
                self.synthetic_win_models.insert(va, m);
            }
        }
        va
    }

    pub(super) fn eval_synthetic_loader_api(
        &mut self,
        import: windows_seh::Import,
        root_base: u64,
    ) -> Option<u64> {
        match import {
            windows_seh::Import::IsDebuggerPresent => {
                self.anti_debug_virtualized_reads =
                    self.anti_debug_virtualized_reads.saturating_add(1);
                Some(0)
            }
            windows_seh::Import::CheckRemoteDebuggerPresent => {
                let pb = self.get_reg("rdx");
                if pb != 0 {
                    self.ram_overlay.write_slice(pb, &0u32.to_le_bytes(), true);
                }
                self.anti_debug_virtualized_reads =
                    self.anti_debug_virtualized_reads.saturating_add(1);
                Some(1)
            }
            windows_seh::Import::NtQueryInformationProcess => {
                let info_class = self.get_reg("rdx") as u32;
                let info_ptr = self.get_reg("r8");
                let info_len = self.get_reg("r9") as u32;
                let sp = self.get_reg("rsp");
                let ret_len_ptr = self.read_int(sp.wrapping_add(0x28), 8);
                match info_class {
                    7 => {
                        // ProcessDebugPort -> 0 (not debugged), STATUS_SUCCESS
                        if info_ptr != 0 {
                            let sz = (info_len as usize).min(8);
                            self.ram_overlay.write_slice(info_ptr, &vec![0u8; sz], true);
                        }
                        if ret_len_ptr != 0 {
                            let written = info_len.min(8);
                            self.ram_overlay
                                .write_slice(ret_len_ptr, &written.to_le_bytes(), true);
                        }
                        self.anti_debug_virtualized_reads =
                            self.anti_debug_virtualized_reads.saturating_add(1);
                        Some(0)
                    }
                    0x1E => {
                        // ProcessDebugObjectHandle -> 0, STATUS_PORT_NOT_SET
                        if info_ptr != 0 {
                            let sz = (info_len as usize).min(8);
                            self.ram_overlay.write_slice(info_ptr, &vec![0u8; sz], true);
                        }
                        if ret_len_ptr != 0 {
                            self.ram_overlay
                                .write_slice(ret_len_ptr, &0u32.to_le_bytes(), true);
                        }
                        self.anti_debug_virtualized_reads =
                            self.anti_debug_virtualized_reads.saturating_add(1);
                        Some(0xC000_0353)
                    }
                    0x1F => {
                        // ProcessDebugFlags -> 1 (NoDebugInherit = not debugged), STATUS_SUCCESS
                        if info_ptr != 0 && info_len >= 4 {
                            self.ram_overlay
                                .write_slice(info_ptr, &1u32.to_le_bytes(), true);
                        }
                        if ret_len_ptr != 0 {
                            self.ram_overlay
                                .write_slice(ret_len_ptr, &4u32.to_le_bytes(), true);
                        }
                        self.anti_debug_virtualized_reads =
                            self.anti_debug_virtualized_reads.saturating_add(1);
                        Some(0)
                    }
                    _ => {
                        if info_ptr != 0 && info_len > 0 {
                            let sz = (info_len as usize).min(256);
                            self.ram_overlay.write_slice(info_ptr, &vec![0u8; sz], true);
                        }
                        Some(0)
                    }
                }
            }
            windows_seh::Import::NtSetInformationThread => {
                if self.get_reg("rdx") == 0x11 {
                    // ThreadHideFromDebugger
                    self.anti_debug_virtualized_reads =
                        self.anti_debug_virtualized_reads.saturating_add(1);
                }
                Some(0)
            }
            windows_seh::Import::OutputDebugString => {
                self.anti_debug_virtualized_reads =
                    self.anti_debug_virtualized_reads.saturating_add(1);
                Some(0)
            }
            windows_seh::Import::LoadLibraryA | windows_seh::Import::GetModuleHandleA => {
                let ptr = self.get_reg("rcx");
                if ptr == 0 {
                    return Some(if root_base != 0 {
                        root_base
                    } else {
                        0x1_4000_0000
                    });
                }
                let raw = self.read_cstring(ptr, 260).to_ascii_lowercase();
                if raw.is_empty() {
                    return Some(0);
                }
                let key = if raw.ends_with(".dll") {
                    raw
                } else {
                    format!("{raw}.dll")
                };
                if let Some(&base) = self.synthetic_win_modules.get(&key) {
                    return Some(base);
                }
                let base = self.next_synth_module_base;
                self.next_synth_module_base = self.next_synth_module_base.wrapping_add(0x10_0000);
                self.synthetic_win_modules.insert(key, base);
                Some(base)
            }
            windows_seh::Import::LoadLibraryW | windows_seh::Import::GetModuleHandleW => {
                let ptr = self.get_reg("rcx");
                if ptr == 0 {
                    return Some(if root_base != 0 {
                        root_base
                    } else {
                        0x1_4000_0000
                    });
                }
                let raw = self.read_utf16le_cstring(ptr, 260).to_ascii_lowercase();
                if raw.is_empty() {
                    return Some(0);
                }
                let key = if raw.ends_with(".dll") {
                    raw
                } else {
                    format!("{raw}.dll")
                };
                if let Some(&base) = self.synthetic_win_modules.get(&key) {
                    return Some(base);
                }
                let base = self.next_synth_module_base;
                self.next_synth_module_base = self.next_synth_module_base.wrapping_add(0x10_0000);
                self.synthetic_win_modules.insert(key, base);
                Some(base)
            }
            windows_seh::Import::GetProcAddress => {
                let hmod = self.get_reg("rcx");
                let proc_arg = self.get_reg("rdx");
                let lib = self
                    .synthetic_win_modules
                    .iter()
                    .find_map(|(name, &base)| (base == hmod).then_some(name.clone()))
                    .unwrap_or_else(|| "unknown.dll".to_owned());
                let sym = if proc_arg < 0x10000 {
                    format!("Ordinal_{proc_arg}")
                } else {
                    self.read_cstring(proc_arg, 256)
                };
                if sym.is_empty() {
                    return Some(0);
                }
                Some(self.alloc_synthetic_win_export(&lib, &sym))
            }
            windows_seh::Import::TlsAlloc => {
                let idx = self.next_win_tls_index;
                if idx >= 64 {
                    return Some(0xFFFF_FFFF);
                }
                self.next_win_tls_index += 1;
                self.win_tls_slots.insert(idx, 0);
                Some(u64::from(idx))
            }
            windows_seh::Import::TlsGetValue => {
                let idx = self.get_reg("rcx") as u32;
                Some(self.win_tls_slots.get(&idx).copied().unwrap_or(0))
            }
            windows_seh::Import::TlsSetValue => {
                let idx = self.get_reg("rcx") as u32;
                let val = self.get_reg("rdx");
                self.win_tls_slots.insert(idx, val);
                Some(1)
            }
            windows_seh::Import::TlsFree => {
                let idx = self.get_reg("rcx") as u32;
                self.win_tls_slots.remove(&idx);
                Some(1)
            }
            windows_seh::Import::GetProcessHeap => Some(0x7FF7_2000_0000),
            windows_seh::Import::HeapAlloc => {
                let flags = self.get_reg("rdx") as u32;
                let size = self.get_reg("r8").clamp(16, 4 * 1024 * 1024);
                let aligned = size.next_multiple_of(16);
                let addr = self.win_heap_cursor;
                let end = addr.saturating_add(aligned);
                self.win_heap_cursor = end;
                if !self
                    .win_extra_rw
                    .iter()
                    .any(|r| r.start <= addr && r.end >= end)
                {
                    let lo = addr & !0xFFF;
                    let hi = end.next_multiple_of(0x1000);
                    self.win_extra_rw.push(lo..hi);
                }
                if flags & 8 != 0 {
                    for off in 0..aligned.min(0x10000) {
                        self.ram_overlay.insert_written(addr + off, 0);
                    }
                }
                Some(addr)
            }
            windows_seh::Import::HeapReAlloc => {
                let old_ptr = self.get_reg("r8");
                let size = self.get_reg("r9").clamp(16, 4 * 1024 * 1024);
                let aligned = size.next_multiple_of(16);
                let addr = self.win_heap_cursor;
                let end = addr.saturating_add(aligned);
                self.win_heap_cursor = end;
                if !self
                    .win_extra_rw
                    .iter()
                    .any(|r| r.start <= addr && r.end >= end)
                {
                    let lo = addr & !0xFFF;
                    let hi = end.next_multiple_of(0x1000);
                    self.win_extra_rw.push(lo..hi);
                }
                if old_ptr != 0 {
                    for off in 0..aligned.min(0x10000) {
                        let b = self.read_byte(old_ptr.wrapping_add(off));
                        self.ram_overlay.insert_written(addr + off, b);
                    }
                }
                Some(addr)
            }
            windows_seh::Import::HeapFree => Some(1),
            windows_seh::Import::GetLastError => Some(u64::from(self.win_last_error)),
            windows_seh::Import::SetLastError => {
                self.win_last_error = self.get_reg("rcx") as u32;
                Some(0)
            }
            windows_seh::Import::GetCurrentProcess => Some(u64::MAX),
            windows_seh::Import::GetCurrentProcessId => Some(0x1000),
            windows_seh::Import::GetCurrentThreadId => Some(0x1004),
            windows_seh::Import::GetTickCount | windows_seh::Import::GetTickCount64 => {
                self.virtual_tick_ms = self.virtual_tick_ms.wrapping_add(1);
                self.anti_debug_virtualized_reads =
                    self.anti_debug_virtualized_reads.saturating_add(1);
                Some(self.virtual_tick_ms)
            }
            windows_seh::Import::QueryPerformanceCounter => {
                self.virtual_qpc = self.virtual_qpc.wrapping_add(100);
                self.anti_debug_virtualized_reads =
                    self.anti_debug_virtualized_reads.saturating_add(1);
                let out_ptr = self.get_reg("rcx");
                if out_ptr != 0 {
                    self.ram_overlay
                        .write_slice(out_ptr, &self.virtual_qpc.to_le_bytes(), true);
                }
                Some(1)
            }
            windows_seh::Import::GetSystemTimeAsFileTime => {
                let out_ptr = self.get_reg("rcx");
                if out_ptr != 0 {
                    self.ram_overlay.write_slice(
                        out_ptr,
                        &0x01DB_0000_0000_0000u64.to_le_bytes(),
                        true,
                    );
                }
                Some(0)
            }
            windows_seh::Import::IsProcessorFeaturePresent => {
                Some(u64::from(self.get_reg("rcx") <= 23))
            }
            windows_seh::Import::InitializeCriticalSection => Some(1),
            windows_seh::Import::EnterCriticalSection
            | windows_seh::Import::LeaveCriticalSection
            | windows_seh::Import::DeleteCriticalSection => Some(0),
            windows_seh::Import::EncodePointer | windows_seh::Import::DecodePointer => {
                Some(self.get_reg("rcx") ^ 0x5A5A_5A5A_5A5A_5A5A)
            }
            windows_seh::Import::CrtMalloc => {
                let size = self.get_reg("rcx").clamp(16, 4 * 1024 * 1024);
                let aligned = size.next_multiple_of(16);
                let addr = self.win_heap_cursor;
                let end = addr.saturating_add(aligned);
                self.win_heap_cursor = end;
                if !self
                    .win_extra_rw
                    .iter()
                    .any(|r| r.start <= addr && r.end >= end)
                {
                    let lo = addr & !0xFFF;
                    let hi = end.next_multiple_of(0x1000);
                    self.win_extra_rw.push(lo..hi);
                }
                Some(addr)
            }
            windows_seh::Import::CrtCalloc => {
                let total = self
                    .get_reg("rcx")
                    .saturating_mul(self.get_reg("rdx"))
                    .clamp(16, 4 * 1024 * 1024);
                let aligned = total.next_multiple_of(16);
                let addr = self.win_heap_cursor;
                let end = addr.saturating_add(aligned);
                self.win_heap_cursor = end;
                if !self
                    .win_extra_rw
                    .iter()
                    .any(|r| r.start <= addr && r.end >= end)
                {
                    let lo = addr & !0xFFF;
                    let hi = end.next_multiple_of(0x1000);
                    self.win_extra_rw.push(lo..hi);
                }
                for off in 0..aligned.min(0x10000) {
                    self.ram_overlay.insert_written(addr + off, 0);
                }
                Some(addr)
            }
            windows_seh::Import::CrtFree => Some(0),
            windows_seh::Import::CrtMemcpy => {
                let dst = self.get_reg("rcx");
                let src = self.get_reg("rdx");
                let len = self.get_reg("r8").min(0x10000) as usize;
                if dst != 0 && src != 0 && len > 0 {
                    let buf = self.read_memory(src, len);
                    self.write_memory(dst, &buf);
                }
                Some(dst)
            }
            windows_seh::Import::CrtMemset => {
                let dst = self.get_reg("rcx");
                let val = (self.get_reg("rdx") & 0xFF) as u8;
                let len = self.get_reg("r8").min(0x10000) as usize;
                if dst != 0 && len > 0 {
                    let buf = vec![val; len];
                    self.write_memory(dst, &buf);
                }
                Some(dst)
            }
            windows_seh::Import::CrtStrlen => {
                let ptr = self.get_reg("rcx");
                if ptr == 0 {
                    return Some(0);
                }
                let mut n = 0u64;
                while n < 0x10000 && self.read_byte(ptr.wrapping_add(n)) != 0 {
                    n += 1;
                }
                Some(n)
            }
            _ => None,
        }
    }

    /// Seed an in-memory Win64 `TEB -> PEB -> PEB_LDR_DATA -> InMemoryOrderModuleList`
    /// together with a valid synthetic `kernel32.dll` PE32+ export directory so importless
    /// packers performing PEB walking + export hashing resolve Win64 APIs cleanly.
    pub(super) fn seed_synthetic_win64_peb(&mut self, analysis: &Analysis) {
        let mut teb = self.get_reg("gs_base");
        if teb == 0 {
            teb = 0x7FF7_0000_0000;
            self.set_reg("gs_base", teb);
        }
        let peb = 0x7FF7_0000_1000_u64;
        let ldr = 0x7FF7_0000_1200_u64;
        let ldr_exe = 0x7FF7_0000_1300_u64;
        let ldr_k32 = 0x7FF7_0000_1400_u64;
        let str_exe = 0x7FF7_0000_1500_u64;
        let str_k32 = 0x7FF7_0000_1580_u64;
        let k32_base = 0x7FF8_0010_0000_u64;

        let teb_lo = teb & !0xFFF;
        let teb_hi = teb.saturating_add(0x200).next_multiple_of(0x1000);
        self.win_extra_rw.push(teb_lo..teb_hi);
        self.win_extra_rw.push(peb..peb + 0x2000);
        self.win_extra_rw.push(k32_base..k32_base + 0x2000);
        self.win_extra_rw.push(0x7FF7_2000_0000..0x7FF7_2020_0000);
        // Synthetic ProcessHeap header: Flags (+0x70) = HEAP_GROWABLE (2), ForceFlags (+0x74) = 0.
        self.seed_memory(0x7FF7_2000_0070, &2u32.to_le_bytes());
        self.seed_memory(0x7FF7_2000_0074, &0u32.to_le_bytes());

        let image_base = analysis.layout.image_base.unwrap_or(0x1_4000_0000);
        let entry_va = analysis.layout.entry.unwrap_or(image_base);
        let image_size = analysis
            .layout
            .sections
            .iter()
            .map(|s| s.address.saturating_add(s.size).saturating_sub(image_base))
            .max()
            .unwrap_or(0x1_0000) as u32;

        // TEB fields: StackBase(+0x08), StackLimit(+0x10), self(+0x30),
        // ClientId.UniqueProcess(+0x40), UniqueThread(+0x48), PEB(+0x60), LastErrorValue(+0x68)
        let sp = self.get_reg("rsp");
        self.seed_synthetic_ro(
            teb.wrapping_add(0x08),
            &sp.saturating_add(0x4000).to_le_bytes(),
        );
        self.seed_synthetic_ro(
            teb.wrapping_add(0x10),
            &sp.saturating_sub(0x4000).to_le_bytes(),
        );
        self.seed_synthetic_ro(teb.wrapping_add(0x30), &teb.to_le_bytes());
        self.seed_synthetic_ro(teb.wrapping_add(0x40), &0x1000u64.to_le_bytes());
        self.seed_synthetic_ro(teb.wrapping_add(0x48), &0x1004u64.to_le_bytes());
        self.seed_synthetic_ro(teb.wrapping_add(0x60), &peb.to_le_bytes());
        self.seed_synthetic_ro(teb.wrapping_add(0x68), &0u32.to_le_bytes());

        // PEB fields: BeingDebugged(+0x02)=0, ImageBaseAddress(+0x10), Ldr(+0x18), ProcessHeap(+0x30), NtGlobalFlag(+0xBC)=0
        self.seed_synthetic_ro(peb.wrapping_add(0x02), &[0]);
        self.seed_synthetic_ro(peb.wrapping_add(0x10), &image_base.to_le_bytes());
        self.seed_synthetic_ro(peb.wrapping_add(0x18), &ldr.to_le_bytes());
        self.seed_synthetic_ro(peb.wrapping_add(0x30), &0x7FF7_2000_0000u64.to_le_bytes());
        self.seed_synthetic_ro(peb.wrapping_add(0xBC), &0u32.to_le_bytes());

        // UTF-16LE DLL names
        let write_u16_str = |emu: &mut Self, va: u64, s: &str| -> u16 {
            let units: Vec<u16> = s.encode_utf16().collect();
            for (idx, u) in units.iter().enumerate() {
                emu.seed_synthetic_ro(va.wrapping_add((idx * 2) as u64), &u.to_le_bytes());
            }
            emu.seed_synthetic_ro(
                va.wrapping_add((units.len() * 2) as u64),
                &0u16.to_le_bytes(),
            );
            (units.len() * 2) as u16
        };
        let exe_len = write_u16_str(self, str_exe, "app.exe");
        let k32_len = write_u16_str(self, str_k32, "KERNEL32.DLL");

        // PEB_LDR_DATA heads
        self.seed_synthetic_ro(ldr.wrapping_add(0x10), &ldr_exe.to_le_bytes()); // InLoadOrder.Flink
        self.seed_synthetic_ro(ldr.wrapping_add(0x18), &ldr_k32.to_le_bytes());
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x20),
            &ldr_exe.wrapping_add(0x10).to_le_bytes(),
        ); // InMemoryOrder.Flink
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x28),
            &ldr_k32.wrapping_add(0x10).to_le_bytes(),
        );
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x30),
            &ldr_k32.wrapping_add(0x20).to_le_bytes(),
        ); // InInitOrder.Flink
        self.seed_synthetic_ro(
            ldr.wrapping_add(0x38),
            &ldr_k32.wrapping_add(0x20).to_le_bytes(),
        );

        // Entry 0: exe
        self.seed_synthetic_ro(ldr_exe, &ldr_k32.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x08, &ldr.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x10, &ldr_k32.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x18, &ldr.wrapping_add(0x20).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x30, &image_base.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x38, &entry_va.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x40, &image_size.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x48, &exe_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x4A, &(exe_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x50, &str_exe.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x58, &exe_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x5A, &(exe_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_exe + 0x60, &str_exe.to_le_bytes());

        // Entry 1: KERNEL32.DLL
        self.seed_synthetic_ro(ldr_k32, &ldr.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x08, &ldr_exe.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x10, &ldr.wrapping_add(0x20).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x18, &ldr_exe.wrapping_add(0x10).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x20, &ldr.wrapping_add(0x30).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x28, &ldr.wrapping_add(0x30).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x30, &k32_base.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x38, &k32_base.wrapping_add(0x1000).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x40, &0x2000u32.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x48, &k32_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x4A, &(k32_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x50, &str_k32.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x58, &k32_len.to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x5A, &(k32_len + 2).to_le_bytes());
        self.seed_synthetic_ro(ldr_k32 + 0x60, &str_k32.to_le_bytes());

        // Register module bases
        self.synthetic_win_modules
            .insert("kernel32.dll".into(), k32_base);
        self.synthetic_win_modules
            .insert("kernelbase.dll".into(), k32_base);
        self.synthetic_win_modules
            .insert("ntdll.dll".into(), 0x7FF8_0020_0000);
        self.synthetic_win_modules
            .insert("user32.dll".into(), 0x7FF8_0030_0000);

        // Build minimal valid PE32+ image for KERNEL32.DLL at `k32_base` with sorted exports
        let mut k32 = vec![0u8; 0x2000];
        k32[0..2].copy_from_slice(b"MZ");
        k32[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
        k32[0x80..0x84].copy_from_slice(b"PE\0\0");
        k32[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
        k32[0x86..0x88].copy_from_slice(&1u16.to_le_bytes());
        k32[0x94..0x96].copy_from_slice(&0xF0u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x98usize;
        k32[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+
        k32[opt + 24..opt + 32].copy_from_slice(&k32_base.to_le_bytes());
        k32[opt + 56..opt + 60].copy_from_slice(&0x2000u32.to_le_bytes()); // SizeOfImage
        k32[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes());
        // DataDirectory[0] = Export Directory at RVA 0x200, size 0x600
        k32[opt + 112..opt + 116].copy_from_slice(&0x200u32.to_le_bytes());
        k32[opt + 116..opt + 120].copy_from_slice(&0x600u32.to_le_bytes());

        // Preserve indices 0..10 (referenced directly by PEB-walk tests); append new anti-debug stubs after index 9.
        let exports_list: [(&str, windows_seh::Import); 13] = [
            ("ExitProcess", windows_seh::Import::ExitProcess),
            ("GetModuleHandleA", windows_seh::Import::GetModuleHandleA),
            ("GetModuleHandleW", windows_seh::Import::GetModuleHandleW),
            ("GetProcAddress", windows_seh::Import::GetProcAddress),
            ("IsDebuggerPresent", windows_seh::Import::IsDebuggerPresent),
            ("LoadLibraryA", windows_seh::Import::LoadLibraryA),
            ("LoadLibraryW", windows_seh::Import::LoadLibraryW),
            ("VirtualAlloc", windows_seh::Import::VirtualAlloc),
            ("VirtualFree", windows_seh::Import::VirtualFree),
            ("VirtualProtect", windows_seh::Import::VirtualProtect),
            (
                "CheckRemoteDebuggerPresent",
                windows_seh::Import::CheckRemoteDebuggerPresent,
            ),
            ("OutputDebugStringA", windows_seh::Import::OutputDebugString),
            ("OutputDebugStringW", windows_seh::Import::OutputDebugString),
        ];
        let count = exports_list.len() as u32;
        k32[0x210..0x214].copy_from_slice(&1u32.to_le_bytes()); // Base
        k32[0x214..0x218].copy_from_slice(&count.to_le_bytes()); // NumberOfFunctions
        k32[0x218..0x21C].copy_from_slice(&count.to_le_bytes()); // NumberOfNames
        k32[0x21C..0x220].copy_from_slice(&0x240u32.to_le_bytes()); // AddressOfFunctions
        k32[0x220..0x224].copy_from_slice(&0x280u32.to_le_bytes()); // AddressOfNames
        k32[0x224..0x228].copy_from_slice(&0x2C0u32.to_le_bytes()); // AddressOfNameOrdinals

        let mut str_cursor = 0x300usize;
        for (idx, &(name, model)) in exports_list.iter().enumerate() {
            let fn_rva = (0x800 + idx * 0x10) as u32;
            k32[0x240 + idx * 4..0x240 + (idx + 1) * 4].copy_from_slice(&fn_rva.to_le_bytes());
            k32[0x280 + idx * 4..0x280 + (idx + 1) * 4]
                .copy_from_slice(&(str_cursor as u32).to_le_bytes());
            k32[0x2C0 + idx * 2..0x2C0 + (idx + 1) * 2]
                .copy_from_slice(&(idx as u16).to_le_bytes());
            let nb = name.as_bytes();
            k32[str_cursor..str_cursor + nb.len()].copy_from_slice(nb);
            str_cursor += nb.len() + 1;
            k32[fn_rva as usize] = 0xC3; // ret
            let stub_va = k32_base + u64::from(fn_rva);
            self.synthetic_win_exports
                .insert(stub_va, ("kernel32.dll".into(), name.into()));
            self.synthetic_win_models.insert(stub_va, model);
        }
        self.seed_synthetic_ro(k32_base, &k32);
    }

    pub(super) fn eval_posix_ptrace(&mut self, request: u64) -> u64 {
        if request == 0 {
            // PTRACE_TRACEME: first call returns 0, subsequent calls return -1 (EPERM)
            self.anti_debug_virtualized_reads = self.anti_debug_virtualized_reads.saturating_add(1);
            if !self.posix_ptrace_traceme_called {
                self.posix_ptrace_traceme_called = true;
                0
            } else {
                u64::MAX
            }
        } else {
            u64::MAX
        }
    }

    pub(super) fn eval_posix_open(&mut self, path_ptr: u64) -> Option<u64> {
        if path_ptr == 0 {
            return None;
        }
        let path = self.read_cstring(path_ptr, 256);
        if path == "/proc/self/status" || path == "/proc/thread-self/status" {
            const STATUS_BUF: &[u8] =
                b"Name:\ttarget\nState:\tR (running)\nTgid:\t4096\nPid:\t4096\nPPid:\t1\nTracerPid:\t0\nUid:\t1000\t1000\t1000\t1000\n";
            let fd = self.next_virtual_fd;
            self.next_virtual_fd = self.next_virtual_fd.saturating_add(1);
            self.virtual_fds.insert(fd, (STATUS_BUF.to_vec(), 0));
            self.anti_debug_virtualized_reads = self.anti_debug_virtualized_reads.saturating_add(1);
            Some(fd)
        } else {
            None
        }
    }

    pub(super) fn eval_posix_read(&mut self, fd: u64, buf_ptr: u64, count: u64) -> Option<u64> {
        let (data, pos) = self.virtual_fds.get_mut(&fd)?;
        if *pos >= data.len() || count == 0 {
            return Some(0);
        }
        let avail = data.len() - *pos;
        let take = avail.min(count as usize).min(0x10000);
        let chunk = data[*pos..*pos + take].to_vec();
        *pos += take;
        if buf_ptr != 0 && take > 0 {
            self.ram_overlay.write_slice(buf_ptr, &chunk, true);
        }
        Some(take as u64)
    }

    pub(super) fn eval_posix_close(&mut self, fd: u64) -> Option<u64> {
        self.virtual_fds.remove(&fd).map(|_| 0)
    }

    pub(super) fn eval_posix_fopen(&mut self, path_ptr: u64) -> Option<u64> {
        let fd = self.eval_posix_open(path_ptr)?;
        let fp = self.alloc_heap(16);
        self.virtual_file_ptrs.insert(fp, fd);
        Some(fp)
    }

    pub(super) fn eval_posix_fgets(&mut self, buf_ptr: u64, size: u64, fp: u64) -> Option<u64> {
        let fd = *self.virtual_file_ptrs.get(&fp)?;
        let (data, pos) = self.virtual_fds.get_mut(&fd)?;
        if *pos >= data.len() || size <= 1 {
            return Some(0);
        }
        let max_copy = (size as usize - 1).min(data.len() - *pos).min(0x10000);
        let mut take = max_copy;
        for (i, &b) in data[*pos..*pos + max_copy].iter().enumerate() {
            if b == b'\n' {
                take = i + 1;
                break;
            }
        }
        let mut line = data[*pos..*pos + take].to_vec();
        *pos += take;
        line.push(0);
        if buf_ptr != 0 {
            self.ram_overlay.write_slice(buf_ptr, &line, true);
        }
        Some(buf_ptr)
    }

    pub(super) fn eval_posix_fread(
        &mut self,
        buf_ptr: u64,
        elem_size: u64,
        nmemb: u64,
        fp: u64,
    ) -> Option<u64> {
        let fd = *self.virtual_file_ptrs.get(&fp)?;
        let esz = elem_size.max(1);
        let total = esz.saturating_mul(nmemb).min(0x10000);
        let n = self.eval_posix_read(fd, buf_ptr, total)?;
        Some(n / esz)
    }

    pub(super) fn eval_posix_fclose(&mut self, fp: u64) -> Option<u64> {
        let fd = self.virtual_file_ptrs.remove(&fp)?;
        self.virtual_fds.remove(&fd);
        Some(0)
    }

    pub(super) fn eval_posix_clock_gettime(&mut self, tp_ptr: u64) -> u64 {
        self.virtual_clock_ns = self.virtual_clock_ns.saturating_add(1_000);
        self.anti_debug_virtualized_reads = self.anti_debug_virtualized_reads.saturating_add(1);
        if tp_ptr != 0 {
            let sec = self.virtual_clock_ns / 1_000_000_000;
            let nsec = self.virtual_clock_ns % 1_000_000_000;
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&sec.to_le_bytes());
            raw[8..16].copy_from_slice(&nsec.to_le_bytes());
            self.ram_overlay.write_slice(tp_ptr, &raw, true);
        }
        0
    }

    pub(super) fn eval_posix_gettimeofday(&mut self, tv_ptr: u64) -> u64 {
        self.virtual_clock_ns = self.virtual_clock_ns.saturating_add(1_000);
        self.anti_debug_virtualized_reads = self.anti_debug_virtualized_reads.saturating_add(1);
        if tv_ptr != 0 {
            let sec = self.virtual_clock_ns / 1_000_000_000;
            let usec = (self.virtual_clock_ns % 1_000_000_000) / 1_000;
            let mut raw = [0u8; 16];
            raw[0..8].copy_from_slice(&sec.to_le_bytes());
            raw[8..16].copy_from_slice(&usec.to_le_bytes());
            self.ram_overlay.write_slice(tv_ptr, &raw, true);
        }
        0
    }

    pub(crate) fn read_int_for_shadow(&self, address: u64, size: u16) -> u64 {
        self.read_int(address, size)
    }

    pub(super) fn maybe_record_wx(&mut self, from_pc: u64, to_pc: u64) {
        if !self.ram_overlay.is_written(to_pc) {
            return;
        }
        let first_exec_of_region = !self.wx_executed_written.contains(&to_pc);
        let fresh_entry_from_unwritten = from_pc != to_pc
            && !self.ram_overlay.is_written(from_pc)
            && !self.wx_entry_pcs.contains(&to_pc);
        if !first_exec_of_region && !fresh_entry_from_unwritten {
            return;
        }
        self.wx_entry_pcs.insert(to_pc);
        let (start, size) = if first_exec_of_region {
            let mut start = to_pc;
            while start > 0 && self.ram_overlay.is_written(start - 1) {
                start -= 1;
            }
            let mut end = to_pc.saturating_add(1);
            while self.ram_overlay.is_written(end) {
                self.wx_executed_written.insert(end);
                end = end.saturating_add(1);
            }
            for addr in start..=to_pc {
                self.wx_executed_written.insert(addr);
            }
            (start, (end - start) as usize)
        } else if let Some(existing) = self.wx_transitions.iter().rev().find(|t| {
            to_pc >= t.written_region_start
                && to_pc
                    < t.written_region_start
                        .saturating_add(t.written_region_size as u64)
        }) {
            (existing.written_region_start, existing.written_region_size)
        } else {
            let mut start = to_pc;
            while start > 0 && self.ram_overlay.is_written(start - 1) {
                start -= 1;
            }
            let mut end = to_pc.saturating_add(1);
            while self.ram_overlay.is_written(end) {
                end = end.saturating_add(1);
            }
            (start, (end - start) as usize)
        };
        let stage = self.wx_transitions.len() + 1;
        self.wx_transitions.push(crate::unpack::WxTransition {
            stage,
            step: self.step_count,
            from_pc,
            to_pc,
            written_region_start: start,
            written_region_size: size,
        });
        let written_ranges = self
            .extract_written_ranges()
            .into_iter()
            .map(|(a, buf)| (a, buf.len()))
            .collect();
        self.memory_snapshots
            .push(crate::unpack::MemoryTimelineSnapshot {
                stage,
                step: self.step_count,
                pc: to_pc,
                overlay_bytes: self.ram_overlay.len(),
                written_ranges,
            });
    }

    pub(super) fn push_detailed_trace_event(
        &mut self,
        insn: &ZirInsn,
        trace_mem: Option<(u64, bool)>,
        branch_target: Option<u64>,
        branch_taken: Option<bool>,
    ) {
        if self.detailed_events.len() >= 50_000 {
            return;
        }
        if self.trace_last_pc != Some(insn.address) {
            self.trace_temp_regs.clear();
            self.trace_temp_reads.clear();
            self.trace_last_pc = Some(insn.address);
        }
        let prev_pc = self.detailed_events.last().map(|e| e.pc);
        let regs_snapshot = if prev_pc != Some(insn.address) || branch_target.is_some() {
            self.cpu.registers.clone()
        } else {
            BTreeMap::new()
        };
        let mut src_regs: BTreeSet<String> = BTreeSet::new();
        let mut temp_reads: Vec<(u64, u16)> = Vec::new();
        for inp in &insn.inputs {
            match inp.space {
                Space::Register => {
                    if let Some(name) = &inp.name {
                        src_regs.insert(name.clone());
                    }
                }
                Space::Temp => {
                    if let Some(prev) = self.trace_temp_regs.get(&inp.offset) {
                        src_regs.extend(prev.iter().cloned());
                    }
                    if let Some(rds) = self.trace_temp_reads.get(&inp.offset) {
                        temp_reads.extend_from_slice(rds);
                    }
                }
                _ => {}
            }
        }
        let (dst_reg, dst_val) = match &insn.output {
            Some(out) if out.space == Space::Register => {
                let name = out.name.clone().unwrap_or_default();
                let val = self.read_var(out);
                (Some(name), Some(val))
            }
            Some(out) if out.space == Space::Temp => {
                if insn.op == Op::Load
                    && let Some((ra, false)) = trace_mem
                {
                    let rw = out.size.clamp(1, 8);
                    temp_reads.push((ra, rw));
                }
                if !src_regs.is_empty() {
                    self.trace_temp_regs.insert(out.offset, src_regs.clone());
                }
                if !temp_reads.is_empty() {
                    self.trace_temp_reads.insert(out.offset, temp_reads.clone());
                }
                (None, None)
            }
            _ => (None, None),
        };
        let (mem_addr, mem_val, is_mem_write, mem_width) = match trace_mem {
            Some((addr, true)) => {
                let sz = insn.inputs.get(1).map_or(8, |v| v.size).clamp(1, 8);
                (Some(addr), Some(self.read_int(addr, sz)), true, Some(sz))
            }
            Some((addr, false)) => {
                let sz = insn.output.as_ref().map_or(8, |v| v.size).clamp(1, 8);
                (Some(addr), Some(self.read_int(addr, sz)), false, Some(sz))
            }
            None => {
                if dst_reg.is_some()
                    && let Some(&(ra, rw)) = temp_reads.last()
                {
                    (Some(ra), Some(self.read_int(ra, rw)), false, Some(rw))
                } else {
                    (None, None, false, None)
                }
            }
        };
        let mut note_parts = Vec::new();
        if !src_regs.is_empty() {
            note_parts.push(format!(
                "src_reg={}",
                src_regs.into_iter().collect::<Vec<_>>().join(",")
            ));
        }
        if let Some(mw) = mem_width {
            note_parts.push(format!("mem_w={mw}"));
        }
        let insn_text = if note_parts.is_empty() {
            insn.note.clone()
        } else if let Some(existing) = &insn.note {
            Some(format!("{existing};{}", note_parts.join(";")))
        } else {
            Some(note_parts.join(";"))
        };
        self.detailed_events.push(crate::trace::TraceEvent {
            step: self.step_count,
            pc: insn.address,
            op: format!("{:?}", insn.op),
            insn_text,
            dst_reg,
            dst_val,
            mem_addr,
            mem_val,
            is_mem_write,
            branch_target,
            branch_taken,
            regs_snapshot,
        });
    }
}
