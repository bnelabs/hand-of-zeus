use crate::analysis::Function;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
    sync::{Arc, OnceLock},
};
use zeus_arch::decode::{Decoder, Flow, Instruction};
use zeus_core::{
    arch::{Architecture, Layout},
    db::CodeIndex,
};
use zeus_formats::binary::{ExceptionMechanism, pe_c_exception_sites_in_image};

pub(crate) const LARGE_FILE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const LARGE_CODE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const FUNCTION_BUDGET: usize = 16_384;
pub(crate) const PREVIEW_BUDGET: usize = 256;
pub(crate) const STARTUP_FUNCTIONS: usize = 16;
pub(crate) const CODE_WINDOWS: usize = 16;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct BodyCoverage {
    pub end: u64,
    pub capped: bool,
    pub budget: usize,
}

pub(crate) fn decode_body(
    layout: &Layout,
    payload: &[u8],
    function: &Function,
    noreturn: &BTreeSet<u64>,
    budget: usize,
) -> (Vec<Instruction>, BodyCoverage) {
    let mut coverage = BodyCoverage {
        end: function.start,
        capped: false,
        budget,
    };
    let Some(section) = layout
        .sections
        .iter()
        .find(|section| section.executable && section.contains_file_address(function.start))
    else {
        return (Vec::new(), coverage);
    };
    let bytes = section.bytes(payload);
    let start_offset = (function.start - section.address) as usize;
    let end_offset = function
        .end
        .saturating_sub(section.address)
        .min(bytes.len() as u64) as usize;
    let (Some(bytes), Ok(mut decoder)) = (
        bytes.get(start_offset..end_offset),
        Decoder::new(layout.architecture, layout.endian),
    ) else {
        return (Vec::new(), coverage);
    };

    let mut rows = Vec::new();
    if matches!(
        layout.architecture,
        Architecture::Mips32 | Architecture::Mips64
    ) {
        // The current decoder's flow model does not represent MIPS delay slots.
        coverage.capped = !decoder.section(bytes, function.start, budget, &mut rows);
    } else {
        let mut decoded = BTreeMap::<u64, Instruction>::new();
        let mut pending: Vec<_> =
            pe_c_exception_sites_in_image(payload, layout, function.start..function.end)
                .into_iter()
                .flatten()
                .filter_map(|site| {
                    matches!(site.mechanism, ExceptionMechanism::WindowsExcept { .. })
                        .then_some(site.landing_pad)
                })
                .collect();
        pending.push(function.start);
        let can_branch_to = |address| (function.start..function.end).contains(&address);
        'paths: while let Some(mut address) = pending.pop() {
            while can_branch_to(address) {
                if decoded
                    .range(..=address)
                    .next_back()
                    .is_some_and(|(_, row)| address - row.address < u64::from(row.size))
                {
                    break;
                }
                let offset = (address - function.start) as usize;
                let Some(tail) = bytes.get(offset..) else {
                    break;
                };
                let Some(row) = decoder
                    .decode_one(tail, address)
                    .filter(|row| row.size > 0 && usize::from(row.size) <= tail.len())
                else {
                    break;
                };
                let Some(next) = address.checked_add(u64::from(row.size)) else {
                    break;
                };
                if decoded.range(address..next).next().is_some() {
                    break;
                }
                if decoded.len() == budget {
                    coverage.capped = true;
                    break 'paths;
                }
                let flow = row.flow;
                let target = row.target;
                let delay_slots = row.delay_slots();
                decoded.insert(address, row);
                if matches!(flow, Flow::Conditional | Flow::Jump)
                    && let Some(target) = target.filter(|&target| can_branch_to(target))
                {
                    pending.push(target);
                }
                if delay_slots == 1 && matches!(flow, Flow::Conditional | Flow::Jump | Flow::Return)
                {
                    if let Some(slot_tail) = bytes.get((next - function.start) as usize..)
                        && let Some(slot) = decoder
                            .decode_one(slot_tail, next)
                            .filter(|s| s.size > 0 && usize::from(s.size) <= slot_tail.len())
                        && let Some(after_slot) = next.checked_add(u64::from(slot.size))
                        && can_branch_to(next)
                        && decoded.len() < budget
                    {
                        decoded.insert(next, slot);
                        if flow == Flow::Conditional {
                            address = after_slot;
                            continue;
                        }
                    }
                    break;
                }
                if matches!(flow, Flow::Jump | Flow::Return)
                    || (flow == Flow::Call
                        && target.is_some_and(|target| noreturn.contains(&target)))
                {
                    break;
                }
                address = next;
            }
        }
        rows.extend(decoded.into_values());
    }
    if let Some(last) = rows.last() {
        coverage.end = last.address.saturating_add(u64::from(last.size));
    }
    (rows, coverage)
}

#[derive(Clone, Default)]
pub(crate) struct DemandState {
    pub(crate) function_limits: BTreeMap<u64, u64>,
    pub(crate) bodies: BTreeMap<u64, BodyCoverage>,
    pub(crate) calls: BTreeMap<u64, u64>,
    pub(crate) hot: VecDeque<(Window, Vec<u64>)>,
    pub(crate) manual: Vec<Range<u64>>,
    pub(crate) code_index: Arc<OnceLock<Option<CodeIndex>>>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Window {
    Function(u64),
    Linear(u64),
}

impl DemandState {
    pub(crate) fn read_or_decode(
        &self,
        layout: &Layout,
        bytes: &[u8],
        function: &Function,
        noreturn: &BTreeSet<u64>,
    ) -> (Vec<Instruction>, BodyCoverage) {
        let index = self
            .code_index
            .get_or_init(|| CodeIndex::temporary().ok())
            .as_ref();
        if let Some(cached) =
            index.and_then(|index| index.read_body(function.start, function.end).ok().flatten())
            && let Ok(body) = serde_json::from_slice(&cached)
        {
            return body;
        }
        let result = decode_body(
            layout,
            &bytes[layout.slice.clone()],
            function,
            noreturn,
            FUNCTION_BUDGET,
        );
        if let Some(index) = index
            && let Ok(encoded) = serde_json::to_vec(&result)
        {
            let _ = index.write_body(function.start, function.end, &encoded);
        }
        result
    }

    pub(crate) fn record_calls(&mut self, rows: &[Instruction]) {
        for row in rows {
            if row.flow == Flow::Call
                && let Some(target) = row.target
            {
                self.calls.insert(row.address, target);
            }
        }
    }

    pub(crate) fn is_manual(&self, address: u64) -> bool {
        self.manual.iter().any(|range| range.contains(&address))
    }

    pub(crate) fn touch(&mut self, window: Window) -> bool {
        let Some(index) = self.hot.iter().position(|(key, _)| *key == window) else {
            return false;
        };
        let entry = self.hot.remove(index).expect("resident window");
        self.hot.push_back(entry);
        true
    }

    pub(crate) fn touch_row(&mut self, address: u64) {
        if let Some((window, _)) = self
            .hot
            .iter()
            .rev()
            .find(|(_, rows)| rows.binary_search(&address).is_ok())
        {
            self.touch(*window);
        }
    }

    pub(crate) fn remove(&mut self, window: Window, rows: &mut Vec<Instruction>) {
        if let Some(index) = self.hot.iter().position(|(key, _)| *key == window)
            && let Some((_, addresses)) = self.hot.remove(index)
        {
            self.release(&addresses, rows);
        }
    }

    pub(crate) fn admit(
        &mut self,
        window: Window,
        addresses: Vec<u64>,
        rows: &mut Vec<Instruction>,
    ) {
        let previous = self
            .hot
            .iter()
            .position(|(key, _)| *key == window)
            .and_then(|index| self.hot.remove(index));
        self.hot.push_back((window, addresses));
        if let Some((_, addresses)) = previous {
            self.release(&addresses, rows);
        }
        if self.hot.len() > CODE_WINDOWS
            && let Some((_, addresses)) = self.hot.pop_front()
        {
            self.release(&addresses, rows);
        }
    }

    fn release(&self, addresses: &[u64], rows: &mut Vec<Instruction>) {
        rows.retain(|row| {
            addresses.binary_search(&row.address).is_err()
                || self.is_manual(row.address)
                || self
                    .hot
                    .iter()
                    .any(|(_, other)| other.binary_search(&row.address).is_ok())
        });
    }

    pub(crate) fn apply_function_extents(&mut self, functions: &mut [Function]) {
        self.function_limits = functions
            .iter()
            .map(|function| (function.start, function.end))
            .collect();
        for function in functions {
            let limit = function.end;
            self.apply_extent(function, limit);
        }
    }

    pub(crate) fn apply_extent(&self, function: &mut Function, limit: u64) {
        if function.source != "User" {
            function.end = self
                .bodies
                .get(&function.start)
                .filter(|body| !body.capped && body.end > function.start)
                .map_or(limit, |body| limit.min(body.end));
        }
    }
}
