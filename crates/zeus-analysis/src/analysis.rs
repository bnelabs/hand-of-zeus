use crate::flirt::{self, FlirtMatch};
use crate::signatures::{self, BinaryFingerprint, SignatureHit, SignatureRule};
use crate::yara::{self, YaraHit};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque, hash_map::Entry},
    ops::Range,
    path::Path,
    sync::Arc,
};
use zeus_arch::decode::{Decoder, Flow, Instruction, immediate};
use zeus_core::arch::{Architecture, Layout, SymbolKind};
use zeus_formats::{
    binary, demangle,
    metadata::{self, RuntimeMetadata},
};

pub const DEFAULT_STRING_LENGTH: usize = 5;
pub const MAX_FILE_BYTES: usize = zeus_core::MAX_FILE_BYTES;
const MAX_INSTRUCTIONS: usize = 4_000_000;
const MAX_STRINGS: usize = 100_000;

#[derive(Clone)]
pub struct Function {
    pub start: u64,
    pub end: u64,
    pub name: String,
    pub source: &'static str,
}

#[derive(Clone)]
pub struct TextString {
    pub address: u64,
    pub text: String,
    pub length: usize,
    pub encoding: &'static str,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ReferenceKind {
    Call,
    Branch,
    Data,
}

impl ReferenceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Call => "Call",
            Self::Branch => "Branch",
            Self::Data => "Data",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Reference {
    pub from: u64,
    pub to: u64,
    pub kind: ReferenceKind,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StructOverlay {
    pub type_name: String,
    pub count: usize,
}

#[derive(Clone)]
pub struct Analysis {
    pub bytes: Arc<[u8]>,
    pub layout: Layout,
    pub hash: String,
    pub instructions: Vec<Instruction>,
    pub functions: Vec<Function>,
    pub strings: Vec<TextString>,
    pub warnings: Vec<String>,
    pub fingerprint: BinaryFingerprint,
    pub metadata: RuntimeMetadata,
    pub noreturn_functions: BTreeSet<u64>,
    pub demangled_names: BTreeMap<u64, String>,
    pub data_overrides: BTreeMap<u64, u8>,
    pub struct_overlays: BTreeMap<u64, StructOverlay>,
    incoming: BTreeMap<u64, Vec<Reference>>,
    outgoing: Vec<Reference>,
    names: BTreeMap<u64, String>,
    function_index: BTreeMap<u64, usize>,
}

impl Analysis {
    pub fn read(path: &Path) -> Result<Arc<[u8]>, String> {
        zeus_core::read_bounded_file(path)
    }

    pub fn analyze(
        bytes: Arc<[u8]>,
        slice: Option<usize>,
        raw: Option<zeus_core::arch::RawOptions>,
    ) -> Result<Self, String> {
        let layout = binary::parse(&bytes, slice, raw)?;
        Ok(Self::with_layout(bytes, layout, &mut |_| {}))
    }

    pub fn with_layout(
        bytes: Arc<[u8]>,
        layout: Layout,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        let payload = &bytes[layout.slice.clone()];
        let mut warnings = Vec::new();
        let mut instructions = Vec::new();
        let exec_sections: Vec<_> = layout
            .sections
            .iter()
            .filter(|section| section.executable)
            .collect();
        if !exec_sections.is_empty() {
            stage("decode_instructions");
            if let Err(error) = Decoder::new(layout.architecture, layout.endian) {
                warnings.push(error);
            } else {
                let total_exec_bytes: usize = exec_sections
                    .iter()
                    .map(|section| section.bytes(payload).len())
                    .sum::<usize>()
                    .max(1);
                let decoded_sections: Vec<(String, bool, Vec<Instruction>)> = exec_sections
                    .par_iter()
                    .map(|section| {
                        let sec_bytes = section.bytes(payload);
                        let proportional = ((MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
                            / total_exec_bytes as u128)
                            as usize;
                        let per_section_cap = proportional.clamp(4_096, MAX_INSTRUCTIONS);
                        let mut local = Vec::new();
                        let complete = Decoder::new(layout.architecture, layout.endian)
                            .map(|mut dec| {
                                dec.section(sec_bytes, section.address, per_section_cap, &mut local)
                            })
                            .unwrap_or(false);
                        (section.name.clone(), complete, local)
                    })
                    .collect();
                for (name, complete, mut chunk) in decoded_sections {
                    if !complete {
                        warnings.push(format!(
                            "Instruction decoding stopped in {name}. The file and its bytes are still available."
                        ));
                    }
                    let remaining = MAX_INSTRUCTIONS.saturating_sub(instructions.len());
                    if chunk.len() > remaining {
                        chunk.truncate(remaining);
                    }
                    instructions.extend(chunk);
                }
            }
            if instructions.is_empty() {
                warnings.push("No mapped instructions were found.".into());
            }
        }
        instructions.sort_by_key(|instruction| instruction.address);
        instructions.dedup_by_key(|instruction| instruction.address);

        stage("index_code");
        let mut names = BTreeMap::new();
        let mut demangled_names = BTreeMap::new();
        let mut noreturn_functions = BTreeSet::new();
        for symbol in &layout.symbols {
            if let Some(address) = symbol.address {
                names.entry(address).or_insert_with(|| symbol.name.clone());
                if let Some(pretty) = demangle::demangle(&symbol.name) {
                    demangled_names.entry(address).or_insert(pretty);
                }
                if is_noreturn_symbol(&symbol.name) {
                    noreturn_functions.insert(address);
                }
            }
        }

        let mut layout = layout;
        let metadata = metadata::extract_runtime_metadata(&bytes, &layout);
        for cls in &metadata.objc_classes {
            for (method, imp) in &cls.methods {
                if let Some(va) = imp
                    && layout.section(*va).is_some_and(|s| s.executable)
                {
                    layout.function_starts.push(*va);
                    names
                        .entry(*va)
                        .or_insert_with(|| format!("-[{} {method}]", cls.name));
                }
            }
        }
        for (va, go_name) in &metadata.go_functions {
            if layout.section(*va).is_some_and(|s| s.executable) {
                layout.function_starts.push(*va);
                names.entry(*va).or_insert_with(|| go_name.clone());
            }
        }
        layout.function_starts.sort_unstable();
        layout.function_starts.dedup();

        let functions = collect_functions(&instructions, &layout);
        let function_index = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        let mut outgoing = collect_references(&instructions, &layout);
        outgoing.extend(discover_jump_tables(&instructions, &layout, payload));
        outgoing.sort_unstable();
        outgoing.dedup();
        let mut incoming = BTreeMap::<u64, Vec<_>>::new();
        for &reference in &outgoing {
            incoming.entry(reference.to).or_default().push(reference);
        }
        stage("collect_strings");
        let strings = collect_strings(&layout, payload);
        if strings.len() == MAX_STRINGS {
            warnings.push("The string list reached its 100,000-item limit.".into());
        }
        stage("fingerprint_file");
        let hash = format!("{:x}", Sha256::digest(&bytes));
        let fingerprint = signatures::fingerprint_binary(&bytes, &layout);

        Self {
            bytes,
            layout,
            hash,
            instructions,
            functions,
            strings,
            warnings,
            fingerprint,
            metadata,
            noreturn_functions,
            demangled_names,
            data_overrides: BTreeMap::new(),
            struct_overlays: BTreeMap::new(),
            incoming,
            outgoing,
            names,
            function_index,
        }
    }

    pub fn display_name(&self, address: u64) -> Option<&str> {
        self.demangled_names
            .get(&address)
            .or_else(|| self.names.get(&address))
            .map(String::as_str)
    }

    pub fn is_noreturn(&self, address: u64) -> bool {
        self.noreturn_functions.contains(&address)
    }

    /// Assign or update a user-visible symbol/function name at `address`.
    pub fn rename_symbol(&mut self, address: u64, name: String) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            self.names.remove(&address);
            self.demangled_names.remove(&address);
        } else {
            self.names.insert(address, trimmed.to_owned());
            if let Some(pretty) = demangle::demangle(trimmed) {
                self.demangled_names.insert(address, pretty);
            } else {
                self.demangled_names.remove(&address);
            }
            if let Some(&idx) = self.function_index.get(&address) {
                self.functions[idx].name = trimmed.to_owned();
                self.functions[idx].source = "User";
            }
        }
    }

    pub fn scan_signatures_builtin(&self) -> Vec<SignatureHit> {
        let rules = signatures::builtin_signatures();
        signatures::scan_signatures(&self.bytes, Some(&self.layout), &rules, 512)
    }

    pub fn scan_signatures(&self, rules: &[SignatureRule], max_hits: usize) -> Vec<SignatureHit> {
        signatures::scan_signatures(&self.bytes, Some(&self.layout), rules, max_hits)
    }

    /// Match IDA FLIRT `.pat` text signatures against recognized functions.
    pub fn match_flirt_pat(
        &mut self,
        pat_source: &str,
        apply_names: bool,
        max_hits: usize,
    ) -> Result<Vec<FlirtMatch>, String> {
        let patterns = flirt::parse_pat_file(pat_source)?;
        let hits = flirt::match_flirt_patterns(self, &patterns, max_hits);
        if apply_names {
            self.apply_flirt_names(&hits);
        }
        Ok(hits)
    }

    /// Match the built-in pure-Rust FLIRT database against recognized functions.
    pub fn match_flirt_builtin(&mut self, apply_names: bool, max_hits: usize) -> Vec<FlirtMatch> {
        let patterns = flirt::builtin_flirt_patterns();
        let hits = flirt::match_flirt_patterns(self, &patterns, max_hits);
        if apply_names {
            self.apply_flirt_names(&hits);
        }
        hits
    }

    /// Rename unnamed `sub_*` / `fn_*` functions using matched FLIRT symbol names.
    pub fn apply_flirt_names(&mut self, hits: &[FlirtMatch]) -> usize {
        let mut renamed = 0usize;
        for hit in hits {
            if let Some(func) = self.function(hit.address)
                && (func.name.starts_with("sub_") || func.name.starts_with("fn_"))
            {
                self.rename_symbol(hit.address, hit.matched_symbol.clone());
                renamed += 1;
            }
        }
        renamed
    }

    pub fn scan_yara_builtin(&self) -> Result<Vec<YaraHit>, String> {
        yara::scan_builtin(&self.bytes, Some(&self.layout))
    }

    pub fn scan_yara_custom(&self, source: &str) -> Result<Vec<YaraHit>, String> {
        yara::scan_custom(&self.bytes, Some(&self.layout), source)
    }

    /// Synchronize symbol names, demangled names, and noreturn markers from `self.layout.symbols`.
    pub fn sync_symbols_from_layout(&mut self) {
        for symbol in &self.layout.symbols {
            if let Some(address) = symbol.address {
                self.names
                    .entry(address)
                    .or_insert_with(|| symbol.name.clone());
                if let Some(pretty) = demangle::demangle(&symbol.name) {
                    self.demangled_names.entry(address).or_insert(pretty);
                }
                if is_noreturn_symbol(&symbol.name) {
                    self.noreturn_functions.insert(address);
                }
            }
        }
        self.refresh_graph_and_refs();
    }

    pub fn refresh_graph_and_refs(&mut self) {
        let user_functions: Vec<Function> = self
            .functions
            .iter()
            .filter(|f| f.source == "User")
            .cloned()
            .collect();
        let mut functions = collect_functions(&self.instructions, &self.layout);
        for uf in user_functions {
            functions.retain(|f| f.start != uf.start);
            functions.push(uf);
        }
        functions.sort_by_key(|f| f.start);
        self.functions = functions;
        self.function_index = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        let mut outgoing = collect_references(&self.instructions, &self.layout);
        if let Some(payload) = self.bytes.get(self.layout.slice.clone()) {
            outgoing.extend(discover_jump_tables(
                &self.instructions,
                &self.layout,
                payload,
            ));
        }
        outgoing.sort_unstable();
        outgoing.dedup();
        let mut incoming = BTreeMap::<u64, Vec<_>>::new();
        for &reference in &outgoing {
            incoming.entry(reference.to).or_default().push(reference);
        }
        self.outgoing = outgoing;
        self.incoming = incoming;
    }

    /// Re-decode executable sections overlapping `changed_offsets` against `patched_bytes`
    /// and refresh functions, CFG/call references, and jump tables.
    pub fn redecode_patched(&mut self, patched_bytes: Arc<[u8]>, changed_offsets: &[Range<usize>]) {
        self.bytes = patched_bytes;
        if changed_offsets.is_empty() {
            return;
        }
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return;
        };
        let Ok(mut decoder) = Decoder::new(self.layout.architecture, self.layout.endian) else {
            return;
        };
        let exec_sections: Vec<_> = self
            .layout
            .sections
            .iter()
            .filter(|s| s.executable && s.file_size != 0)
            .cloned()
            .collect();
        let total_exec_bytes: usize = exec_sections
            .iter()
            .map(|s| s.bytes(payload).len())
            .sum::<usize>()
            .max(1);
        let mut touched_addr_ranges: Vec<Range<u64>> = Vec::new();
        let mut replacement_insns = Vec::new();
        for section in exec_sections {
            let sec_file_start = self.layout.slice.start + section.offset;
            let sec_file_end = sec_file_start.saturating_add(section.file_size);
            let overlapping: Vec<&Range<usize>> = changed_offsets
                .iter()
                .filter(|r| r.start < sec_file_end && r.end > sec_file_start)
                .collect();
            if overlapping.is_empty() {
                continue;
            }
            let sec_bytes = section.bytes(payload);
            let fixed_step = match self.layout.architecture {
                Architecture::Arm64
                | Architecture::Arm
                | Architecture::RiscV32
                | Architecture::RiscV64
                | Architecture::Mips32
                | Architecture::Mips64 => Some(4usize),
                _ => None,
            };

            if sec_bytes.len() > 65_536 {
                let mut sec_ranges: Vec<Range<usize>> = overlapping
                    .iter()
                    .filter_map(|r| {
                        let start = r.start.saturating_sub(sec_file_start).min(sec_bytes.len());
                        let end = r
                            .end
                            .min(sec_file_end)
                            .saturating_sub(sec_file_start)
                            .min(sec_bytes.len());
                        (end > start).then_some(start..end)
                    })
                    .collect();
                sec_ranges.sort_by_key(|r| r.start);
                for patch_rel in sec_ranges {
                    if let Some(step) = fixed_step {
                        let win_rel_start = (patch_rel.start / step) * step;
                        let win_rel_end = patch_rel
                            .end
                            .div_ceil(step)
                            .saturating_mul(step)
                            .min(sec_bytes.len());
                        if win_rel_end > win_rel_start {
                            let win_va_start = section.address + win_rel_start as u64;
                            let win_va_end = section.address + win_rel_end as u64;
                            let mut local = Vec::new();
                            let cap = ((win_rel_end - win_rel_start) / step).max(1) + 4;
                            let _ = decoder.section(
                                &sec_bytes[win_rel_start..win_rel_end],
                                win_va_start,
                                cap,
                                &mut local,
                            );
                            touched_addr_ranges.push(win_va_start..win_va_end);
                            replacement_insns.extend(local);
                        }
                    } else {
                        let patch_va_start = section.address + patch_rel.start as u64;
                        let patch_va_end = section.address + patch_rel.end as u64;
                        let prev_idx = self
                            .instructions
                            .partition_point(|ins| ins.address <= patch_va_start);
                        let win_va_start = prev_idx
                            .checked_sub(1)
                            .map(|i| self.instructions[i].address)
                            .filter(|&a| a >= section.address && a <= patch_va_start)
                            .unwrap_or(patch_va_start);
                        let mut rel = (win_va_start - section.address) as usize;
                        let mut local = Vec::new();
                        let invalid_stride = decoder.invalid_stride();
                        for _ in 0..512 {
                            if rel >= sec_bytes.len() {
                                break;
                            }
                            let va = section.address + rel as u64;
                            if va >= patch_va_end
                                && self
                                    .instructions
                                    .binary_search_by_key(&va, |ins| ins.address)
                                    .is_ok()
                            {
                                break;
                            }
                            if let Some(insn) = decoder.decode_one(&sec_bytes[rel..], va)
                                && insn.size > 0
                                && usize::from(insn.size) <= sec_bytes.len() - rel
                            {
                                let sz = usize::from(insn.size);
                                local.push(insn);
                                rel += sz;
                            } else {
                                let sz = invalid_stride.min(sec_bytes.len() - rel).max(1);
                                let operands = sec_bytes[rel..rel + sz]
                                    .iter()
                                    .map(|byte| format!("0x{byte:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                local.push(Instruction {
                                    address: va,
                                    size: sz as u8,
                                    mnemonic: ".byte".into(),
                                    operands,
                                    flow: Flow::Linear,
                                    target: None,
                                    data_target: None,
                                });
                                rel += sz;
                            }
                        }
                        let win_va_end = section.address + rel as u64;
                        if win_va_end > win_va_start {
                            touched_addr_ranges.push(win_va_start..win_va_end);
                            replacement_insns.extend(local);
                        }
                    }
                }
                continue;
            }

            let proportional = ((MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
                / total_exec_bytes as u128) as usize;
            let existing_start = self
                .instructions
                .partition_point(|ins| ins.address < section.address);
            let existing_end = self
                .instructions
                .partition_point(|ins| ins.address < section.address + section.file_size as u64);
            let cap = proportional
                .clamp(4_096, MAX_INSTRUCTIONS)
                .max(existing_end.saturating_sub(existing_start));
            let mut local = Vec::new();
            let complete = decoder.section(sec_bytes, section.address, cap, &mut local);
            let covered_end = if complete {
                section.address + section.file_size as u64
            } else {
                local
                    .last()
                    .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
                    .unwrap_or(section.address)
            };
            touched_addr_ranges.push(section.address..covered_end);
            replacement_insns.extend(local);

            for patch_range in overlapping {
                let local_off = patch_range.start.saturating_sub(sec_file_start);
                let patch_addr = section.address + local_off as u64;
                if patch_addr >= covered_end
                    && let Some(tail) = sec_bytes.get(local_off..)
                {
                    let mut extra = Vec::new();
                    let _ = decoder.section(tail, patch_addr, 4_096, &mut extra);
                    let extra_end = extra
                        .last()
                        .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
                        .unwrap_or(patch_addr);
                    if extra_end > patch_addr {
                        touched_addr_ranges.push(patch_addr..extra_end);
                        replacement_insns.extend(extra);
                    }
                }
            }
        }
        if !touched_addr_ranges.is_empty() {
            self.instructions.retain(|ins| {
                !touched_addr_ranges
                    .iter()
                    .any(|range| range.contains(&ins.address))
            });
            self.instructions.extend(replacement_insns);
            self.instructions.sort_by_key(|ins| ins.address);
            self.instructions.dedup_by_key(|ins| ins.address);
            let saved_overrides = self.data_overrides.clone();
            for (addr, width) in saved_overrides {
                self.define_data_inner(addr, width);
            }
            self.refresh_graph_and_refs();
        }
    }

    /// Decode instructions on demand at an executable address missed by initial limits.
    pub fn ensure_decoded_at(&mut self, address: u64, window_insns: usize) -> bool {
        if self.instruction_index(address).is_some() {
            return false;
        }
        let Some(section) = self
            .layout
            .section(address)
            .filter(|s| s.executable && s.contains_file_address(address))
            .cloned()
        else {
            return false;
        };
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return false;
        };
        let Ok(mut decoder) = Decoder::new(self.layout.architecture, self.layout.endian) else {
            return false;
        };
        let local = (address - section.address) as usize;
        let sec_bytes = section.bytes(payload);
        let next_existing = self
            .instructions
            .get(
                self.instructions
                    .partition_point(|ins| ins.address < address),
            )
            .map(|ins| ins.address)
            .unwrap_or(section.address + section.file_size as u64);
        let limit_len =
            usize::try_from(next_existing.saturating_sub(address)).unwrap_or(usize::MAX);
        let Some(tail) = sec_bytes.get(local..) else {
            return false;
        };
        let slice = &tail[..tail.len().min(limit_len)];
        let mut extra = Vec::new();
        let _ = decoder.section(slice, address, window_insns.max(1), &mut extra);
        if extra.is_empty() {
            return false;
        }
        self.instructions.extend(extra);
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        self.refresh_graph_and_refs();
        true
    }

    /// Force code decoding starting at `address` and optionally declare/name a user function.
    pub fn define_code(
        &mut self,
        address: u64,
        window_insns: usize,
        create_fn_name: Option<String>,
    ) -> bool {
        let Some(section) = self
            .layout
            .section(address)
            .filter(|s| s.contains_file_address(address))
            .cloned()
        else {
            return false;
        };
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return false;
        };
        let Ok(mut decoder) = Decoder::new(self.layout.architecture, self.layout.endian) else {
            return false;
        };
        let local = (address - section.address) as usize;
        let Some(tail) = section.bytes(payload).get(local..) else {
            return false;
        };
        let mut decoded = Vec::new();
        let _ = decoder.section(tail, address, window_insns.clamp(1, 4_096), &mut decoded);
        if decoded.is_empty() {
            return false;
        }
        let decoded_end = decoded
            .last()
            .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
            .unwrap_or(address);
        let stale_overrides: Vec<u64> = self
            .data_overrides
            .range(address..decoded_end)
            .map(|(&a, _)| a)
            .collect();
        for a in stale_overrides {
            self.data_overrides.remove(&a);
        }
        self.instructions.retain(|ins| {
            let end = ins.address.saturating_add(u64::from(ins.size));
            end <= address || ins.address >= decoded_end
        });
        self.instructions.extend(decoded);
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);

        if create_fn_name.is_some() || self.function(address).is_none() {
            let name = create_fn_name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| format!("sub_{address:X}"));
            if let Some(explicit) = create_fn_name.filter(|n| !n.trim().is_empty()) {
                self.names.insert(address, explicit);
            }
            self.functions.retain(|f| f.start != address);
            self.functions.push(Function {
                start: address,
                end: decoded_end,
                name,
                source: "User",
            });
        }
        self.refresh_graph_and_refs();
        true
    }

    fn define_data_inner(&mut self, address: u64, width: u8) -> bool {
        let width = match width {
            1 | 2 | 4 | 8 => width,
            _ => 1,
        };
        let bytes = self.bytes_at(address, usize::from(width)).to_vec();
        if bytes.is_empty() {
            return false;
        }
        let big = self.layout.endian == binary::Endian::Big;
        let (mnemonic, len, operands) = match (width, bytes.len()) {
            (8, 8) => {
                let arr: [u8; 8] = bytes.try_into().unwrap();
                let val = if big {
                    u64::from_be_bytes(arr)
                } else {
                    u64::from_le_bytes(arr)
                };
                ("dq", 8_u8, format!("0x{val:016X}"))
            }
            (4, 4..) => {
                let arr: [u8; 4] = bytes[..4].try_into().unwrap();
                let val = if big {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                };
                ("dd", 4_u8, format!("0x{val:08X}"))
            }
            (2, 2..) => {
                let arr: [u8; 2] = bytes[..2].try_into().unwrap();
                let val = if big {
                    u16::from_be_bytes(arr)
                } else {
                    u16::from_le_bytes(arr)
                };
                ("dw", 2_u8, format!("0x{val:04X}"))
            }
            _ => ("db", 1_u8, format!("0x{:02X}", bytes[0])),
        };
        let end_addr = address.saturating_add(u64::from(len));
        let overlapping: Vec<u64> = self
            .data_overrides
            .range(address..end_addr)
            .map(|(&a, _)| a)
            .collect();
        for a in overlapping {
            self.data_overrides.remove(&a);
        }
        self.data_overrides.insert(address, len);
        self.instructions.retain(|ins| {
            let ins_end = ins.address.saturating_add(u64::from(ins.size));
            ins_end <= address || ins.address >= end_addr
        });
        self.instructions.push(Instruction {
            address,
            size: len,
            mnemonic: mnemonic.into(),
            operands,
            flow: Flow::Linear,
            target: None,
            data_target: None,
        });
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        true
    }

    /// Mark an address as data of width 1, 2, 4, or 8 bytes.
    pub fn define_data(&mut self, address: u64, width: u8) -> bool {
        if !self.define_data_inner(address, width) {
            return false;
        }
        self.refresh_graph_and_refs();
        true
    }

    fn define_struct_overlay_inner(
        &mut self,
        address: u64,
        type_name: &str,
        count: usize,
        types: &zeus_types::TypeLibrary,
    ) -> Result<usize, String> {
        let ty = types
            .get(type_name)
            .ok_or_else(|| format!("Type `{type_name}` is not defined in the type library."))?;
        let ptr_bytes = u64::from(self.layout.bits / 8).max(4);
        let layout = zeus_types::compute_layout(ty, types, ptr_bytes)?;
        let elem_size = usize::try_from(layout.size)
            .ok()
            .filter(|&sz| sz > 0)
            .ok_or_else(|| format!("Type `{type_name}` has zero byte size."))?;
        let count = count.clamp(1, 256);
        let total_bytes = elem_size
            .checked_mul(count)
            .ok_or_else(|| "Struct array byte size overflow.".to_owned())?;
        if self.bytes_at(address, elem_size).len() < elem_size {
            return Err(format!(
                "Insufficient mapped bytes at 0x{address:X} for `{type_name}` ({elem_size} B)."
            ));
        }
        let end_addr = address.saturating_add(total_bytes as u64);
        let stale_data: Vec<u64> = self
            .data_overrides
            .range(address..end_addr)
            .map(|(&a, _)| a)
            .collect();
        for a in stale_data {
            self.data_overrides.remove(&a);
        }
        let stale_overlays: Vec<u64> = self
            .struct_overlays
            .range(address..end_addr)
            .map(|(&a, _)| a)
            .collect();
        for a in stale_overlays {
            self.struct_overlays.remove(&a);
        }
        self.instructions.retain(|ins| {
            let ins_end = ins.address.saturating_add(u64::from(ins.size));
            ins_end <= address || ins.address >= end_addr
        });

        let big = self.layout.endian == binary::Endian::Big;
        let mut emitted = 0usize;
        for idx in 0..count {
            let elem_base = address.saturating_add((idx * elem_size) as u64);
            let idx_prefix = if count > 1 {
                format!("[{idx}]")
            } else {
                String::new()
            };
            if layout.fields.is_empty() {
                let raw = self.bytes_at(elem_base, elem_size);
                if raw.is_empty() {
                    break;
                }
                let (mnemonic, val) = format_overlay_value(raw, big);
                self.instructions.push(Instruction {
                    address: elem_base,
                    size: raw.len().clamp(1, 255) as u8,
                    mnemonic: mnemonic.into(),
                    operands: format!("{val} ; {type_name}{idx_prefix}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                });
                emitted += 1;
            } else {
                for field in &layout.fields {
                    let fsize = usize::try_from(field.size).unwrap_or(1).max(1);
                    let faddr = elem_base.saturating_add(field.offset);
                    let raw = self.bytes_at(faddr, fsize);
                    if raw.is_empty() {
                        break;
                    }
                    let (mnemonic, val) = format_overlay_value(raw, big);
                    self.instructions.push(Instruction {
                        address: faddr,
                        size: raw.len().clamp(1, 255) as u8,
                        mnemonic: mnemonic.into(),
                        operands: format!("{val} ; {type_name}{idx_prefix}.{}", field.name),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                    });
                    emitted += 1;
                }
            }
        }
        if emitted == 0 {
            return Err("No bytes available to emit struct overlay.".into());
        }
        self.struct_overlays.insert(
            address,
            StructOverlay {
                type_name: type_name.to_owned(),
                count,
            },
        );
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        Ok(emitted)
    }

    /// Apply a typed struct/typedef (or array of `count` elements) at `address`.
    pub fn define_struct_overlay(
        &mut self,
        address: u64,
        type_name: &str,
        count: usize,
        types: &zeus_types::TypeLibrary,
    ) -> Result<usize, String> {
        let emitted = self.define_struct_overlay_inner(address, type_name, count, types)?;
        self.refresh_graph_and_refs();
        Ok(emitted)
    }

    /// Clear a typed struct/array overlay starting at `address` back to raw `.byte` rows.
    pub fn clear_struct_overlay(&mut self, address: u64) -> bool {
        if self.struct_overlays.contains_key(&address) {
            self.undefine_at(address)
        } else {
            false
        }
    }

    /// Re-apply all stored struct/array overlays (e.g., after live patching or `.zeusdb` load).
    pub fn reapply_struct_overlays(&mut self, types: &zeus_types::TypeLibrary) {
        if self.struct_overlays.is_empty() {
            return;
        }
        let saved: Vec<(u64, StructOverlay)> = self
            .struct_overlays
            .iter()
            .map(|(&addr, ov)| (addr, ov.clone()))
            .collect();
        for (addr, ov) in saved {
            let _ = self.define_struct_overlay_inner(addr, &ov.type_name, ov.count, types);
        }
        self.refresh_graph_and_refs();
    }

    /// Clear code or data/struct definition at `address` back to raw `.byte` rows.
    pub fn undefine_at(&mut self, address: u64) -> bool {
        let mut had_override = self.data_overrides.remove(&address).is_some();
        let removed_overlay = self.struct_overlays.remove(&address);
        had_override |= removed_overlay.is_some();
        self.functions
            .retain(|f| !(f.source == "User" && f.start == address));
        let Some(idx) = self.instruction_index(address) else {
            if had_override {
                self.refresh_graph_and_refs();
            }
            return had_override;
        };
        if let Some(ov) = removed_overlay {
            let prefix_single = format!("; {}", ov.type_name);
            let prefix_dot = format!("; {}.", ov.type_name);
            let prefix_arr = format!("; {}[", ov.type_name);
            let to_clear: Vec<(u64, u8)> = self.instructions[idx..]
                .iter()
                .take_while(|row| {
                    row.operands.contains(&prefix_dot)
                        || row.operands.contains(&prefix_arr)
                        || row.operands.ends_with(&prefix_single)
                })
                .map(|row| (row.address, row.size))
                .collect();
            self.instructions
                .retain(|row| !to_clear.iter().any(|&(a, _)| a == row.address));
            for (row_addr, row_size) in to_clear {
                let bytes = self.bytes_at(row_addr, usize::from(row_size)).to_vec();
                for (offset, b) in bytes.into_iter().enumerate() {
                    self.instructions.push(Instruction {
                        address: row_addr.saturating_add(offset as u64),
                        size: 1,
                        mnemonic: ".byte".into(),
                        operands: format!("0x{b:02X}"),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                    });
                }
            }
        } else {
            let ins = self.instructions.remove(idx);
            let bytes = self.bytes_at(ins.address, usize::from(ins.size)).to_vec();
            for (offset, b) in bytes.into_iter().enumerate() {
                self.instructions.push(Instruction {
                    address: ins.address.saturating_add(offset as u64),
                    size: 1,
                    mnemonic: ".byte".into(),
                    operands: format!("0x{b:02X}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                });
            }
        }
        self.instructions.sort_by_key(|row| row.address);
        self.instructions.dedup_by_key(|row| row.address);
        self.refresh_graph_and_refs();
        true
    }

    pub fn default_address(&self) -> u64 {
        self.layout
            .entry
            .or_else(|| self.functions.first().map(|f| f.start))
            .or_else(|| self.layout.sections.first().map(|s| s.address))
            .unwrap_or_default()
    }

    pub fn instruction_index(&self, address: u64) -> Option<usize> {
        let index = self
            .instructions
            .partition_point(|instruction| instruction.address <= address)
            .checked_sub(1)?;
        let instruction = &self.instructions[index];
        (address - instruction.address < u64::from(instruction.size)).then_some(index)
    }

    pub fn instruction_range(&self, start: u64, end: u64) -> Range<usize> {
        let start = self
            .instructions
            .partition_point(|instruction| instruction.address < start);
        let end = self
            .instructions
            .partition_point(|instruction| instruction.address < end);
        start..end
    }

    pub fn function(&self, address: u64) -> Option<&Function> {
        let (&_, &index) = self.function_index.range(..=address).next_back()?;
        let function = &self.functions[index];
        (address < function.end).then_some(function)
    }

    pub fn symbol(&self, address: u64) -> Option<&str> {
        self.names.get(&address).map(String::as_str).or_else(|| {
            self.function_index
                .get(&address)
                .map(|&index| self.functions[index].name.as_str())
        })
    }

    pub fn by_name(&self, label: &str) -> Option<u64> {
        self.names
            .iter()
            .find(|(_, name)| name.as_str() == label)
            .map(|(&address, _)| address)
            .or_else(|| {
                self.functions
                    .iter()
                    .find(|function| function.name == label)
                    .map(|function| function.start)
            })
    }

    pub fn named_addresses(&self) -> impl Iterator<Item = (u64, &str)> {
        self.names
            .iter()
            .map(|(&address, name)| (address, name.as_str()))
    }

    pub fn incoming(&self, address: u64) -> &[Reference] {
        self.incoming
            .get(&address)
            .map(Vec::as_slice)
            .unwrap_or_default()
    }

    pub fn outgoing(&self, start: u64, end: u64) -> &[Reference] {
        let first = self
            .outgoing
            .partition_point(|reference| reference.from < start);
        let last = self
            .outgoing
            .partition_point(|reference| reference.from < end);
        &self.outgoing[first..last]
    }

    pub fn shortest_call_path(&self, from: &Function, to: &Function) -> Option<Vec<Reference>> {
        let mut queue = VecDeque::from([from]);
        let mut previous = HashMap::<u64, (u64, Reference)>::new();
        while let Some(function) = queue.pop_front() {
            if function.start == to.start {
                let mut path = Vec::new();
                let mut address = to.start;
                while address != from.start {
                    let (caller, call) = previous[&address];
                    path.push(call);
                    address = caller;
                }
                path.reverse();
                return Some(path);
            }
            for &call in self.outgoing(function.start, function.end) {
                if call.kind != ReferenceKind::Call || call.to == from.start {
                    continue;
                }
                let Some(&callee) = self.function_index.get(&call.to) else {
                    continue;
                };
                if let Entry::Vacant(entry) = previous.entry(call.to) {
                    entry.insert((function.start, call));
                    queue.push_back(&self.functions[callee]);
                }
            }
        }
        None
    }

    pub fn bytes_at(&self, address: u64, count: usize) -> &[u8] {
        let Some(offset) = self.layout.file_offset(address) else {
            return &[];
        };
        self.bytes
            .get(offset..offset.saturating_add(count))
            .unwrap_or_default()
    }
}

fn format_overlay_value(bytes: &[u8], big: bool) -> (&'static str, String) {
    match bytes.len() {
        1 => ("db", format!("0x{:02X}", bytes[0])),
        2 => {
            let val = if big {
                u16::from_be_bytes([bytes[0], bytes[1]])
            } else {
                u16::from_le_bytes([bytes[0], bytes[1]])
            };
            ("dw", format!("0x{val:04X}"))
        }
        4 => {
            let arr: [u8; 4] = bytes[..4].try_into().unwrap();
            let val = if big {
                u32::from_be_bytes(arr)
            } else {
                u32::from_le_bytes(arr)
            };
            ("dd", format!("0x{val:08X}"))
        }
        8 => {
            let arr: [u8; 8] = bytes[..8].try_into().unwrap();
            let val = if big {
                u64::from_be_bytes(arr)
            } else {
                u64::from_le_bytes(arr)
            };
            ("dq", format!("0x{val:016X}"))
        }
        _ => {
            let hex: Vec<String> = bytes.iter().take(8).map(|b| format!("{b:02X}")).collect();
            let suffix = if bytes.len() > 8 { " …" } else { "" };
            (".bytes", format!("[{}{}]", hex.join(" "), suffix))
        }
    }
}

fn is_noreturn_symbol(name: &str) -> bool {
    let clean = name.trim_start_matches('_');
    matches!(
        clean,
        "abort"
            | "exit"
            | "Exit"
            | "quick_exit"
            | "stack_chk_fail"
            | "assert_fail"
            | "assert_rtn"
            | "cxa_throw"
            | "cxa_rethrow"
            | "rust_begin_unwind"
            | "ExitProcess"
            | "TerminateProcess"
            | "longjmp"
            | "siglongjmp"
            | "err"
            | "errx"
            | "panic"
    ) || name.contains("panicking::panic")
}

fn collect_functions(instructions: &[Instruction], layout: &Layout) -> Vec<Function> {
    let mut seeds = BTreeMap::<u64, (String, u64, &'static str)>::new();
    let is_instruction = |address| {
        instructions
            .binary_search_by_key(&address, |row| row.address)
            .is_ok()
    };

    for symbol in &layout.symbols {
        if let Some(address) = symbol.address
            && symbol.kind == SymbolKind::Function
            && is_instruction(address)
        {
            seeds
                .entry(address)
                .or_insert_with(|| (symbol.name.clone(), symbol.size, "Symbol table"));
        }
    }
    for &address in &layout.function_starts {
        if is_instruction(address) {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, "Function starts table"));
        }
    }
    if let Some(address) = layout.entry.filter(|&address| is_instruction(address)) {
        seeds
            .entry(address)
            .or_insert_with(|| ("entry".into(), 0, "File entry point"));
    }
    let mut declared_ranges = BTreeMap::new();
    for (&address, (_, size, _)) in &seeds {
        if *size > 0 {
            declared_ranges.insert(address, address.saturating_add(*size));
        }
    }
    let raw_reachable = layout
        .raw
        .map(|_| reachable_code(instructions, layout.entry));
    for (index, instruction) in instructions.iter().enumerate() {
        if instruction.flow != Flow::Call
            || raw_reachable
                .as_ref()
                .is_some_and(|reachable| !reachable[index])
        {
            continue;
        }
        let Some(address) = instruction.target else {
            continue;
        };
        let Ok(target) = instructions.binary_search_by_key(&address, |row| row.address) else {
            continue;
        };
        if raw_reachable
            .as_ref()
            .is_some_and(|reachable| !reachable[target])
        {
            continue;
        }
        let in_declared_function = declared_ranges
            .range(..=address)
            .next_back()
            .is_some_and(|(_, &end)| address < end);
        let is_import_stub = layout.section(address).is_some_and(|section| {
            section.name.contains("stubs") || section.name.starts_with(".plt")
        });
        if !in_declared_function && !is_import_stub {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, "Direct call target"));
        }
    }
    for section in layout
        .sections
        .iter()
        .filter(|s| s.executable && s.file_size != 0)
    {
        let end = section.address + section.file_size as u64;
        if seeds.range(section.address..end).next().is_none() && is_instruction(section.address) {
            seeds.insert(section.address, (section.name.clone(), 0, "Section start"));
        }
    }

    let mut functions = Vec::with_capacity(seeds.len());
    let mut seeds = seeds.into_iter().peekable();
    while let Some((start, (name, size, source))) = seeds.next() {
        let Some(section) = layout.section(start) else {
            continue;
        };
        let last_instruction = instructions
            .partition_point(|row| row.address < section.address + section.file_size as u64);
        let decoded_end = instructions
            .get(last_instruction.saturating_sub(1))
            .map(|row| row.address.saturating_add(u64::from(row.size)))
            .unwrap_or(start);
        let limit = seeds
            .peek()
            .map_or(decoded_end, |(next, _)| (*next).min(decoded_end));
        let end = if size == 0 {
            limit
        } else {
            start.saturating_add(size).min(limit)
        };
        if end > start {
            functions.push(Function {
                start,
                end,
                name,
                source,
            });
        }
    }
    functions
}

fn reachable_code(instructions: &[Instruction], entry: Option<u64>) -> Vec<bool> {
    // Raw mappings can contain inline data, so start at the entry and follow decoded control flow.
    let mut reached = vec![false; instructions.len()];
    let mut pending: Vec<_> = entry.into_iter().collect();
    while let Some(mut address) = pending.pop() {
        let Ok(start) = instructions.binary_search_by_key(&address, |row| row.address) else {
            continue;
        };
        for (row, seen) in instructions[start..].iter().zip(&mut reached[start..]) {
            if *seen || row.address != address || row.mnemonic == ".byte" {
                break;
            }
            *seen = true;
            pending.extend(row.target);
            if matches!(row.flow, Flow::Return | Flow::Jump) {
                break;
            }
            address = address.saturating_add(u64::from(row.size));
        }
    }
    reached
}

fn collect_references(instructions: &[Instruction], layout: &Layout) -> Vec<Reference> {
    let mut references = Vec::new();
    let mut pages = HashMap::<&str, (u64, u64)>::new();
    for instruction in instructions {
        let address = instruction.address;
        if let Some(to) = instruction
            .target
            .filter(|&to| layout.section(to).is_some())
        {
            let kind = if instruction.flow == Flow::Call {
                ReferenceKind::Call
            } else {
                ReferenceKind::Branch
            };
            references.push(Reference {
                from: address,
                to,
                kind,
            });
        }
        let mut data_target = instruction.data_target;
        if layout.architecture == Architecture::Arm64 {
            let mut operands = instruction.operands.split(',').map(str::trim);
            let destination = operands.next().unwrap_or_default();
            let source = operands.next().unwrap_or_default();
            if instruction.mnemonic == "adrp" {
                if let Some(page) = immediate(source) {
                    pages.insert(destination, (page, address));
                }
            } else {
                if instruction.mnemonic == "add"
                    && !instruction.operands.contains("lsl")
                    && let Some(&(page, origin)) = pages.get(source)
                    && address.saturating_sub(origin) <= 24
                {
                    data_target = operands
                        .next()
                        .and_then(immediate)
                        .and_then(|offset| page.checked_add(offset));
                }
                pages.remove(destination);
            }
        }
        if let Some(to) = data_target.filter(|&to| layout.section(to).is_some()) {
            references.push(Reference {
                from: address,
                to,
                kind: ReferenceKind::Data,
            });
        }
        if instruction.flow != Flow::Linear {
            pages.clear();
        }
    }
    references.sort_unstable();
    references.dedup();
    references
}

fn parse_operand_addr(insn: &Instruction) -> Option<u64> {
    if let Some(target) = insn.data_target {
        return Some(target);
    }
    let ops = insn.operands.as_str();
    if let (Some(l), Some(r)) = (ops.find('['), ops.rfind(']'))
        && l < r
    {
        let inner = ops[l + 1..r].trim();
        if let Some(addr) = immediate(inner) {
            return Some(addr);
        }
        if let Some(rest) = inner.strip_prefix("rip").map(str::trim) {
            if let Some(disp) = rest.strip_prefix('+').map(str::trim).and_then(immediate) {
                return insn
                    .address
                    .checked_add(u64::from(insn.size))
                    .and_then(|next| next.checked_add(disp));
            }
            if let Some(disp) = rest.strip_prefix('-').map(str::trim).and_then(immediate) {
                return insn
                    .address
                    .checked_add(u64::from(insn.size))
                    .and_then(|next| next.checked_sub(disp));
            }
        }
    }
    ops.split(',')
        .next_back()
        .map(str::trim)
        .and_then(immediate)
}

fn discover_jump_tables(
    instructions: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    let mut jump_refs = Vec::new();
    let ptr_bytes = match layout.architecture {
        Architecture::X86
        | Architecture::Arm
        | Architecture::Thumb
        | Architecture::RiscV32
        | Architecture::Mips32
        | Architecture::Avr => 4,
        _ => 8,
    };
    let read_u32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = payload.get(off..off + 4)?.try_into().ok()?;
        Some(match layout.endian {
            binary::Endian::Little => u32::from_le_bytes(s),
            binary::Endian::Big => u32::from_be_bytes(s),
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let s: [u8; 8] = payload.get(off..off + 8)?.try_into().ok()?;
        Some(match layout.endian {
            binary::Endian::Little => u64::from_le_bytes(s),
            binary::Endian::Big => u64::from_be_bytes(s),
        })
    };

    for (idx, insn) in instructions.iter().enumerate() {
        if insn.flow != Flow::Jump || insn.target.is_some() || insn.operands.trim().is_empty() {
            continue;
        }
        let Some(jmp_sec) = layout.section(insn.address) else {
            continue;
        };
        let jmp_sec_end = jmp_sec.address.saturating_add(jmp_sec.file_size as u64);
        let window_start = idx.saturating_sub(24);

        let mut bound: Option<usize> = None;
        let mut table_candidates: Vec<u64> = Vec::new();
        let mut adr_bases: Vec<u64> = Vec::new();
        let mut has_byte_table_load = false;
        let mut has_half_table_load = false;
        let mut arm64_pages: HashMap<String, (u64, u64)> = HashMap::new();

        for prev in &instructions[window_start..idx] {
            if matches!(prev.mnemonic.as_str(), "cmp" | "sub" | "subs")
                && let Some(imm) = prev.operands.split(',').nth(1).and_then(immediate)
                && (1..=512).contains(&imm)
            {
                bound = Some(imm as usize + 1);
            }
            if matches!(prev.mnemonic.as_str(), "ldrb" | "ldurb") {
                has_byte_table_load = true;
            }
            if matches!(prev.mnemonic.as_str(), "ldrh" | "ldrsh" | "ldurh") {
                has_half_table_load = true;
            }
            if layout.architecture == Architecture::Arm64 {
                let mut ops = prev.operands.split(',').map(str::trim);
                let dst = ops.next().unwrap_or_default();
                let src = ops.next().unwrap_or_default();
                if prev.mnemonic == "adrp"
                    && let Some(page) = immediate(src)
                {
                    arm64_pages.insert(dst.to_owned(), (page, prev.address));
                } else if prev.mnemonic == "adr" {
                    let target = prev.data_target.or_else(|| {
                        let s = src.trim_start_matches('#');
                        if let Some(neg) = s.strip_prefix('-') {
                            immediate(neg).map(|m| prev.address.wrapping_sub(m))
                        } else {
                            immediate(s).map(|m| prev.address.wrapping_add(m))
                        }
                    });
                    if let Some(addr) = target {
                        adr_bases.push(addr);
                    }
                } else if prev.mnemonic == "add"
                    && !prev.operands.contains("lsl")
                    && let Some(&(page, origin)) = arm64_pages.get(src)
                    && prev.address.saturating_sub(origin) <= 48
                    && let Some(off) = ops.next().and_then(immediate)
                    && let Some(addr) = page.checked_add(off)
                    && layout.file_offset(addr).is_some()
                {
                    table_candidates.push(addr);
                }
            }
            if prev.flow == Flow::Linear
                && let Some(addr) =
                    parse_operand_addr(prev).filter(|&a| layout.file_offset(a).is_some())
            {
                table_candidates.push(addr);
            }
        }

        let max_entries = bound.unwrap_or(64).clamp(2, 513);
        let is_valid_case_target = |addr: u64| -> bool {
            addr >= jmp_sec.address
                && addr < jmp_sec_end
                && instructions
                    .binary_search_by_key(&addr, |row| row.address)
                    .is_ok()
        };

        'tables: for table_addr in table_candidates.into_iter().rev() {
            // `payload` is already sliced by `layout.slice`, so subtract `layout.slice.start`.
            let Some(base_off) = layout
                .file_offset(table_addr)
                .and_then(|off| off.checked_sub(layout.slice.start))
            else {
                continue;
            };

            let mut rel_bases: Vec<u64> = adr_bases.iter().copied().rev().collect();
            if !rel_bases.contains(&table_addr) {
                rel_bases.push(table_addr);
            }

            // Encoding 1: Pointer-sized absolute targets
            let mut abs_targets = Vec::new();
            for i in 0..max_entries {
                let off = base_off + i * ptr_bytes;
                let candidate = if ptr_bytes == 8 {
                    read_u64(off)
                } else {
                    read_u32(off).map(u64::from)
                };
                if let Some(target) = candidate.filter(|&t| is_valid_case_target(t)) {
                    abs_targets.push(target);
                } else {
                    break;
                }
            }
            if abs_targets.len() >= 2 {
                for to in abs_targets {
                    jump_refs.push(Reference {
                        from: insn.address,
                        to,
                        kind: ReferenceKind::Branch,
                    });
                }
                break 'tables;
            }

            // Encoding 2: Signed 32-bit offsets relative to `adr` base or `table_addr`
            for &rel_base in &rel_bases {
                let mut rel32_targets = Vec::new();
                for i in 0..max_entries {
                    let off = base_off + i * 4;
                    if let Some(raw) = read_u32(off) {
                        let target = rel_base.wrapping_add(raw as i32 as i64 as u64);
                        if is_valid_case_target(target) {
                            rel32_targets.push(target);
                            continue;
                        }
                    }
                    break;
                }
                if rel32_targets.len() >= 2 {
                    for to in rel32_targets {
                        jump_refs.push(Reference {
                            from: insn.address,
                            to,
                            kind: ReferenceKind::Branch,
                        });
                    }
                    break 'tables;
                }
            }

            // Encoding 3: Signed 16-bit scaled offsets (* 4 relative to `rel_base`)
            for &rel_base in &rel_bases {
                let mut rel16_targets = Vec::new();
                for i in 0..max_entries {
                    let off = base_off + i * 2;
                    let Some(pair) = payload.get(off..off + 2).and_then(|s| s.try_into().ok())
                    else {
                        break;
                    };
                    let signed = match layout.endian {
                        binary::Endian::Little => i16::from_le_bytes(pair),
                        binary::Endian::Big => i16::from_be_bytes(pair),
                    };
                    let target = rel_base.wrapping_add(i64::from(signed).wrapping_mul(4) as u64);
                    if is_valid_case_target(target) {
                        rel16_targets.push(target);
                    } else {
                        break;
                    }
                }
                if rel16_targets.len() >= 2 {
                    for to in rel16_targets {
                        jump_refs.push(Reference {
                            from: insn.address,
                            to,
                            kind: ReferenceKind::Branch,
                        });
                    }
                    break 'tables;
                }
            }

            // Encoding 4: Unsigned u8/u16 scaled *4 tables (only when ldrb/ldrh precedes branch)
            if has_half_table_load {
                for &rel_base in &rel_bases {
                    let mut u16_targets = Vec::new();
                    for i in 0..max_entries {
                        let off = base_off + i * 2;
                        let Some(pair) = payload.get(off..off + 2).and_then(|s| s.try_into().ok())
                        else {
                            break;
                        };
                        let val = match layout.endian {
                            binary::Endian::Little => u16::from_le_bytes(pair),
                            binary::Endian::Big => u16::from_be_bytes(pair),
                        };
                        let target = rel_base.wrapping_add(u64::from(val) * 4);
                        if is_valid_case_target(target) {
                            u16_targets.push(target);
                        } else {
                            break;
                        }
                    }
                    if u16_targets.len() >= 2 {
                        for to in u16_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
                    }
                }
            }
            if has_byte_table_load {
                for &rel_base in &rel_bases {
                    let mut u8_targets = Vec::new();
                    for i in 0..max_entries {
                        let Some(&val) = payload.get(base_off + i) else {
                            break;
                        };
                        let target = rel_base.wrapping_add(u64::from(val) * 4);
                        if is_valid_case_target(target) {
                            u8_targets.push(target);
                        } else {
                            break;
                        }
                    }
                    if u8_targets.len() >= 2 {
                        for to in u8_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
                    }
                }
            }
        }
    }
    jump_refs
}

fn collect_strings(layout: &Layout, data: &[u8]) -> Vec<TextString> {
    let mut results = Vec::new();
    for section in layout
        .sections
        .iter()
        .filter(|s| !s.executable || layout.raw.is_some())
    {
        let data = section.bytes(data);
        for (width, label) in [(1, "ASCII"), (2, "UTF-16")] {
            for alignment in 0..width {
                let mut start = alignment;
                let mut chars = Vec::new();
                for (index, pair) in data
                    .get(alignment..)
                    .unwrap_or_default()
                    .chunks_exact(width)
                    .enumerate()
                {
                    let (value, high) = if width == 1 || layout.endian == binary::Endian::Little {
                        (pair[0], pair.get(1).copied().unwrap_or(0))
                    } else {
                        (pair[1], pair[0])
                    };
                    let offset = alignment + index * width;
                    if high == 0
                        && (value.is_ascii_graphic()
                            || matches!(value, b' ' | b'\n' | b'\r' | b'\t'))
                    {
                        if chars.is_empty() {
                            start = offset;
                        }
                        if chars.len() < 4096 {
                            chars.push(value);
                        }
                    } else {
                        if value == 0 && high == 0 && chars.len() >= DEFAULT_STRING_LENGTH {
                            let length = (offset - start) / width;
                            results.push(TextString {
                                address: section.address + start as u64,
                                text: String::from_utf8_lossy(&chars).into_owned(),
                                length,
                                encoding: label,
                            });
                            if results.len() >= MAX_STRINGS {
                                return results;
                            }
                        }
                        chars.clear();
                    }
                }
            }
        }
    }
    results.sort_by_key(|string| string.address);
    results
}

#[derive(Clone, Copy, Debug)]
pub enum EdgeKind {
    Taken,
    Fallthrough,
    Jump,
}

pub struct GraphNode {
    pub address: u64,
    pub instructions: Range<usize>,
    pub rank: usize,
}

pub struct GraphEdge {
    pub from: usize,
    pub to: usize,
    pub kind: EdgeKind,
}

pub struct Graph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl Graph {
    pub fn build(analysis: &Analysis, function: &Function) -> Result<Self, &'static str> {
        Self::collect(analysis, function, 8_000, 600)
    }

    pub fn for_pseudocode(analysis: &Analysis, function: &Function) -> Result<Self, &'static str> {
        Self::collect(analysis, function, 24_000, 3_000)
    }

    fn collect(
        analysis: &Analysis,
        function: &Function,
        instruction_limit: usize,
        block_limit: usize,
    ) -> Result<Self, &'static str> {
        let range = analysis.instruction_range(function.start, function.end);
        if range.is_empty() {
            return Err("This function has no decoded instructions.");
        }
        if range.len() > instruction_limit {
            return Err(
                "This function exceeds the instruction limit for this view. Use linear code to inspect it.",
            );
        }
        let instructions = &analysis.instructions[range.clone()];
        let locations: BTreeSet<_> = instructions
            .iter()
            .map(|instruction| instruction.address)
            .collect();
        let mut starts = BTreeSet::from([function.start]);
        for (index, instruction) in instructions.iter().enumerate() {
            if matches!(instruction.flow, Flow::Conditional | Flow::Jump) {
                if let Some(target) = instruction
                    .target
                    .filter(|target| locations.contains(target))
                {
                    starts.insert(target);
                } else if instruction.flow == Flow::Jump && instruction.target.is_none() {
                    for reference in analysis
                        .outgoing(instruction.address, instruction.address.saturating_add(1))
                    {
                        if reference.kind == ReferenceKind::Branch
                            && locations.contains(&reference.to)
                        {
                            starts.insert(reference.to);
                        }
                    }
                }
            }
            if let Some(next) = instructions.get(index + 1)
                && (matches!(
                    instruction.flow,
                    Flow::Conditional | Flow::Jump | Flow::Return
                ) || instruction
                    .address
                    .saturating_add(u64::from(instruction.size))
                    != next.address)
            {
                starts.insert(next.address);
            }
        }
        if starts.len() > block_limit {
            return Err(
                "This function exceeds the block limit for this view. Use linear code to inspect it.",
            );
        }
        let mut starts = starts.into_iter().peekable();
        let mut nodes = Vec::new();
        while let Some(address) = starts.next() {
            let end = starts.peek().copied().unwrap_or(function.end);
            nodes.push(GraphNode {
                address,
                instructions: analysis.instruction_range(address, end),
                rank: usize::MAX,
            });
        }
        let by_start: BTreeMap<_, _> = nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (node.address, index))
            .collect();
        let mut edges = Vec::new();
        for (index, node) in nodes.iter().enumerate() {
            let row = &analysis.instructions[node.instructions.end - 1];
            if matches!(row.flow, Flow::Conditional | Flow::Jump) {
                if let Some(to) = row
                    .target
                    .and_then(|address| by_start.get(&address).copied())
                {
                    let kind = if row.flow == Flow::Conditional {
                        EdgeKind::Taken
                    } else {
                        EdgeKind::Jump
                    };
                    edges.push(GraphEdge {
                        from: index,
                        to,
                        kind,
                    });
                } else if row.flow == Flow::Jump && row.target.is_none() {
                    let mut seen_targets = BTreeSet::new();
                    for reference in analysis.outgoing(row.address, row.address.saturating_add(1)) {
                        if reference.kind == ReferenceKind::Branch
                            && let Some(&to) = by_start.get(&reference.to)
                            && seen_targets.insert(to)
                        {
                            edges.push(GraphEdge {
                                from: index,
                                to,
                                kind: EdgeKind::Jump,
                            });
                        }
                    }
                }
            }
            if !matches!(row.flow, Flow::Jump | Flow::Return)
                && nodes.get(index + 1).is_some_and(|next| {
                    row.address.saturating_add(u64::from(row.size)) == next.address
                })
            {
                edges.push(GraphEdge {
                    from: index,
                    to: index + 1,
                    kind: EdgeKind::Fallthrough,
                });
            }
        }
        nodes[0].rank = 0;
        let mut pending = VecDeque::from([0]);
        while let Some(node) = pending.pop_front() {
            let rank = nodes[node].rank + 1;
            let first = edges.partition_point(|edge| edge.from < node);
            for edge in edges[first..].iter().take_while(|edge| edge.from == node) {
                if nodes[edge.to].rank == usize::MAX {
                    nodes[edge.to].rank = rank;
                    pending.push_back(edge.to);
                }
            }
        }
        let mut orphan_rank = nodes
            .iter()
            .map(|node| node.rank)
            .filter(|&rank| rank != usize::MAX)
            .max()
            .unwrap_or(0)
            + 1;
        for node in &mut nodes {
            if node.rank == usize::MAX {
                node.rank = orphan_rank;
                orphan_rank += 1;
            }
        }
        Ok(Self { nodes, edges })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::analysis::{EdgeKind, ReferenceKind};
    use zeus_core::arch::RawOptions;

    #[test]
    fn sample_links_instructions_functions_strings_and_file_bytes() {
        let bytes = Arc::from(include_bytes!("../../../demo/signal-survey").as_slice());
        let analysis = Analysis::analyze(bytes, None, None).unwrap();
        assert_eq!(analysis.layout.format, "Mach-O");
        assert_eq!(analysis.layout.architecture, Architecture::Arm64);
        assert!(analysis.layout.entry.is_some());
        let start = analysis.by_name("_summarize_readings").unwrap();
        let normalize = analysis.by_name("_normalize_sample").unwrap();
        let function = analysis.function(start).unwrap();
        let offset = analysis.layout.file_offset(start).unwrap();
        assert_eq!(analysis.layout.address_at(offset), Some(start));
        assert_eq!(
            analysis.bytes_at(start, 4),
            &analysis.bytes[offset..offset + 4]
        );
        let call = analysis
            .outgoing(start, function.end)
            .iter()
            .find(|reference| reference.kind == ReferenceKind::Call && reference.to == normalize)
            .unwrap();
        assert!(analysis.incoming(normalize).contains(call));
        let graph = Graph::build(&analysis, function).unwrap();
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| matches!(edge.kind, EdgeKind::Taken))
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| matches!(edge.kind, EdgeKind::Taken)
                    && graph.nodes[edge.to].address <= graph.nodes[edge.from].address)
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| matches!(edge.kind, EdgeKind::Fallthrough))
        );
        let string = analysis
            .strings
            .iter()
            .find(|string| string.text == "Strong signal")
            .unwrap();
        assert!(
            analysis
                .incoming(string.address)
                .iter()
                .any(|reference| reference.kind == ReferenceKind::Data)
        );
        assert!(
            analysis
                .strings
                .iter()
                .any(|string| string.text.contains("Signal survey:"))
        );
        assert!(
            analysis
                .layout
                .symbols
                .iter()
                .any(|symbol| symbol.name == "_printf" && symbol.address.is_some())
        );
    }

    #[test]
    fn sample_call_path_follows_calls_in_order() {
        let bytes = Arc::from(include_bytes!("../../../demo/signal-survey").as_slice());
        let analysis = Analysis::analyze(bytes, None, None).unwrap();
        let function = |name| analysis.function(analysis.by_name(name).unwrap()).unwrap();
        let main = function("_main");
        let report = function("_print_report");
        let summarize = function("_summarize_readings");
        let normalize = function("_normalize_sample");

        let calls = analysis.shortest_call_path(main, normalize).unwrap();
        assert_eq!(calls.len(), 3);
        for (call, (caller, callee)) in
            calls
                .iter()
                .zip([(main, report), (report, summarize), (summarize, normalize)])
        {
            assert_eq!(call.to, callee.start);
            assert_eq!(call.kind, ReferenceKind::Call);
            assert!(analysis.outgoing(caller.start, caller.end).contains(call));
        }
        assert!(analysis.shortest_call_path(normalize, main).is_none());
        assert_eq!(analysis.shortest_call_path(main, main), Some(vec![]));
    }

    #[test]
    fn raw_x86_preserves_address_base_and_direct_jump() {
        let bytes = Arc::from([0x75_u8, 0x02, 0x90, 0xc3, 0xc3]);
        let analysis = Analysis::analyze(
            bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
            }),
        )
        .unwrap();
        assert_eq!(analysis.layout.file_offset(0x4004), Some(4));
        assert_eq!(analysis.instructions[0].target, Some(0x4004));
        assert_eq!(analysis.instructions[0].flow, Flow::Conditional);
        assert_eq!(analysis.instructions[2].flow, Flow::Return);
        assert_eq!(analysis.incoming(0x4004)[0].from, 0x4000);
    }

    #[test]
    fn raw_thumb_discovers_calls_reachable_from_the_entry() {
        let bytes = Arc::from([
            0x00, 0xb5, // push {lr}
            0x00, 0xf0, 0x01, 0xf8, // bl 0x4008
            0x00, 0xbd, // pop {pc}
            0x00, 0xb5, // push {lr}
            0x00, 0xf0, 0x03, 0xf8, // bl 0x4014
            0x00, 0xbd, // pop {pc}
            0x00, 0xf0, 0x02, 0xf8, // unreachable bl 0x4018
            0x03, 0x20, // movs r0, #3
            0x70, 0x47, // bx lr
            0x70, 0x47, // bx lr
        ]);
        let analysis = Analysis::analyze(
            bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x4000,
            }),
        )
        .unwrap();
        let starts: Vec<_> = analysis
            .functions
            .iter()
            .map(|function| function.start)
            .collect();
        assert_eq!(starts, [0x4000, 0x4008, 0x4014]);
        let path = analysis
            .shortest_call_path(&analysis.functions[0], &analysis.functions[2])
            .unwrap();
        let calls: Vec<_> = path
            .iter()
            .map(|reference| (reference.from, reference.to))
            .collect();
        assert_eq!(calls, [(0x4002, 0x4008), (0x400A, 0x4014)]);
    }

    #[test]
    fn all_raw_processor_modes_decode_an_instruction() {
        let fixtures: [(Architecture, &[u8], &str); 10] = [
            (Architecture::Arm64, &[0xc0, 0x03, 0x5f, 0xd6], "ret"),
            (Architecture::Arm, &[0x1e, 0xff, 0x2f, 0xe1], "bx"),
            (Architecture::Thumb, &[0x70, 0x47], "bx"),
            (Architecture::X86, &[0xc3], "ret"),
            (Architecture::X86_64, &[0xc3], "ret"),
            (Architecture::RiscV32, &[0x13, 0x05, 0x15, 0x00], "addi"),
            (Architecture::RiscV64, &[0x13, 0x05, 0x15, 0x00], "addi"),
            (Architecture::Mips32, &[0x08, 0x00, 0xe0, 0x03], "jr"),
            (Architecture::Mips64, &[0x08, 0x00, 0xe0, 0x03], "jr"),
            (Architecture::Avr, &[0x08, 0x95], "ret"),
        ];
        assert_eq!(
            fixtures.map(|(architecture, _, _)| architecture),
            Architecture::RAW
        );
        for (architecture, bytes, mnemonic) in fixtures {
            let analysis = Analysis::analyze(
                Arc::from(bytes),
                None,
                Some(RawOptions {
                    architecture,
                    base: 0x4000,
                }),
            )
            .unwrap();
            assert!(
                analysis.warnings.is_empty(),
                "{architecture:?}: {:?}",
                analysis.warnings
            );
            assert_eq!(analysis.instructions.len(), 1, "{architecture:?}");
            assert_eq!(
                analysis.instructions[0].mnemonic, mnemonic,
                "{architecture:?}"
            );
        }
    }

    #[test]
    fn parsers_accept_minimal_executables_and_reject_truncated_headers() {
        fn bytes(buf: &mut [u8], at: usize, value: &[u8]) {
            buf[at..at + value.len()].copy_from_slice(value);
        }

        let mut elf = vec![0; 0x102];
        bytes(&mut elf, 0, b"\x7fELF\x02\x01\x01");
        bytes(&mut elf, 16, &2_u16.to_le_bytes());
        bytes(&mut elf, 18, &62_u16.to_le_bytes());
        bytes(&mut elf, 20, &1_u32.to_le_bytes());
        bytes(&mut elf, 24, &0x400100_u64.to_le_bytes());
        bytes(&mut elf, 32, &64_u64.to_le_bytes());
        bytes(&mut elf, 52, &64_u16.to_le_bytes());
        bytes(&mut elf, 54, &56_u16.to_le_bytes());
        bytes(&mut elf, 56, &1_u16.to_le_bytes());
        bytes(&mut elf, 64, &1_u32.to_le_bytes());
        bytes(&mut elf, 68, &5_u32.to_le_bytes());
        bytes(&mut elf, 72, &0x100_u64.to_le_bytes());
        bytes(&mut elf, 80, &0x400100_u64.to_le_bytes());
        bytes(&mut elf, 96, &2_u64.to_le_bytes());
        bytes(&mut elf, 104, &2_u64.to_le_bytes());
        bytes(&mut elf, 0x100, &[0x90, 0xc3]);
        assert!(binary::parse(&elf[..63], None, None).is_err());
        assert_eq!(
            binary::embedded_extent(&elf, binary::Embedded::Elf),
            Some(elf.len())
        );
        assert_eq!(
            binary::embedded_extent(&elf[..0x101], binary::Embedded::Elf),
            None
        );
        let linux = Analysis::analyze(elf.into(), None, None).unwrap();
        assert_eq!(linux.layout.format, "ELF");
        assert_eq!(linux.default_address(), 0x400100);
        assert_eq!(linux.instructions[1].mnemonic, "ret");

        let mut pe = vec![0; 0x400];
        bytes(&mut pe, 0, b"MZ");
        bytes(&mut pe, 0x3c, &0x80_u32.to_le_bytes());
        bytes(&mut pe, 0x80, b"PE\0\0");
        bytes(&mut pe, 0x84, &0x8664_u16.to_le_bytes());
        bytes(&mut pe, 0x86, &1_u16.to_le_bytes());
        bytes(&mut pe, 0x94, &0xf0_u16.to_le_bytes());
        bytes(&mut pe, 0x98, &0x20b_u16.to_le_bytes());
        bytes(&mut pe, 0xa8, &0x1000_u32.to_le_bytes());
        bytes(&mut pe, 0xb0, &0x140000000_u64.to_le_bytes());
        bytes(&mut pe, 0xd4, &0x200_u32.to_le_bytes());
        bytes(&mut pe, 0x188, b".text\0\0\0");
        bytes(&mut pe, 0x190, &2_u32.to_le_bytes());
        bytes(&mut pe, 0x194, &0x1000_u32.to_le_bytes());
        bytes(&mut pe, 0x198, &0x200_u32.to_le_bytes());
        bytes(&mut pe, 0x19c, &0x200_u32.to_le_bytes());
        bytes(&mut pe, 0x1ac, &0x6000_0020_u32.to_le_bytes());
        bytes(&mut pe, 0x200, &[0x90, 0xc3]);
        assert!(binary::parse(&pe[..0x180], None, None).is_err());
        assert_eq!(
            binary::embedded_extent(&pe, binary::Embedded::Pe),
            Some(pe.len())
        );
        let windows = Analysis::analyze(pe.into(), None, None).unwrap();
        assert_eq!(windows.layout.format, "PE");
        assert_eq!(windows.default_address(), 0x140001000);
        assert_eq!(windows.layout.file_offset(0x140001001), Some(0x201));
        assert_eq!(windows.instructions[1].mnemonic, "ret");
    }

    #[test]
    fn discovers_indirect_jump_table_targets() {
        // x86-64 switch dispatcher at 0x2000 with 3 relative i32 jump-table entries at 0x2034:
        //   0x2000: 83 F8 02          cmp eax, 2
        //   0x2003: 77 1B             ja 0x2020
        //   0x2005: 48 8D 0D 28 00 00 00  lea rcx, [rip + 0x28] -> 0x2034
        //   0x200C: 48 63 04 81       movsxd rax, dword ptr [rcx + rax*4]
        //   0x2010: 48 01 C8          add rax, rcx
        //   0x2013: FF E0             jmp rax
        //   0x2015..0x2020: nops/ret
        //   0x2020: case 0 (mov eax, 10; ret)
        //   0x2026: case 1 (mov eax, 20; ret)
        //   0x202C: case 2 (mov eax, 30; ret)
        //   0x2032..0x2034: nop; nop
        //   0x2034: [-20i32, -14i32, -8i32]
        let mut raw = vec![
            0x83, 0xF8, 0x02, // cmp eax, 2
            0x77, 0x1B, // ja 0x2020
            0x48, 0x8D, 0x0D, 0x28, 0x00, 0x00, 0x00, // lea rcx, [rip + 0x28]
            0x48, 0x63, 0x04, 0x81, // movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xC8, // add rax, rcx
            0xFF, 0xE0, // jmp rax
        ];
        raw.resize(0x20, 0x90);
        raw.extend_from_slice(&[0xB8, 10, 0, 0, 0, 0xC3]); // 0x2020
        raw.extend_from_slice(&[0xB8, 20, 0, 0, 0, 0xC3]); // 0x2026
        raw.extend_from_slice(&[0xB8, 30, 0, 0, 0, 0xC3]); // 0x202C
        raw.extend_from_slice(&[0x90, 0x90]); // 0x2032..0x2034
        for rel in [-20i32, -14i32, -8i32] {
            raw.extend_from_slice(&rel.to_le_bytes());
        }

        let analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x2000,
            }),
        )
        .unwrap();
        let targets: Vec<u64> = analysis
            .outgoing(0x2013, 0x2014)
            .iter()
            .filter(|r| r.kind == ReferenceKind::Branch)
            .map(|r| r.to)
            .collect();
        assert_eq!(targets, vec![0x2020, 0x2026, 0x202C]);

        // Verify Graph::for_pseudocode wires all 3 switch targets as outgoing Jump edges
        let func = analysis.function(0x2000).unwrap();
        let graph = Graph::for_pseudocode(&analysis, func).unwrap();
        let jmp_node_idx = graph
            .nodes
            .iter()
            .position(|n| {
                analysis.instructions[n.instructions.clone()]
                    .iter()
                    .any(|i| i.address == 0x2013)
            })
            .unwrap();
        let edge_addrs: Vec<u64> = graph
            .edges
            .iter()
            .filter(|e| e.from == jmp_node_idx && matches!(e.kind, EdgeKind::Jump))
            .map(|e| graph.nodes[e.to].address)
            .collect();
        assert_eq!(edge_addrs, vec![0x2020, 0x2026, 0x202C]);
    }

    #[test]
    fn discovers_arm64_adr_relative_jump_table_and_wires_cfg() {
        // Apple Clang ARM64 switch pattern at 0x10000:
        //   0x10000: cmp w0, #2
        //   0x10004: b.hi 0x10040
        //   0x10008: adrp x17, 0x10000
        //   0x1000C: add x17, x17, #0x44 -> table at 0x10044
        //   0x10010: ldrsw x16, [x17, x0, lsl #2]
        //   0x10014: adr x17, 0x10014
        //   0x10018: add x16, x17, x16
        //   0x1001C: br x16
        //   0x10020: case 0 (mov w0, #10; ret)
        //   0x10028: case 1 (mov w0, #20; ret)
        //   0x10030: case 2 (mov w0, #30; ret)
        //   0x10038..0x10040: nop; nop
        //   0x10040: default (mov w0, #0; ret) - wait align table at 0x10048
        let mut words: Vec<u32> = vec![
            0x7100_081F, // 0x10000: cmp w0, #2
            0x5400_0208, // 0x10004: b.hi +0x40 -> 0x10044? Let's encode imm19 = 0x10 -> +0x40 = 0x10044
            0x9000_0011, // 0x10008: adrp x17, 0x10000
            0x9101_3231, // 0x1000C: add x17, x17, #0x4c (0x1004C)
            0xF860_7A30, // 0x10010: ldr x16, [x17, x0, lsl #3] / ldrsw -> let's use real ldrsw: 0xB8A0_7A30
            0x1000_0011, // 0x10014: adr x17, #0 -> 0x10014
            0x8B10_0230, // 0x10018: add x16, x17, x16
            0xD61F_0200, // 0x1001C: br x16
            0x5280_0140, // 0x10020: mov w0, #10
            0xD65F_03C0, // 0x10024: ret
            0x5280_0280, // 0x10028: mov w0, #20
            0xD65F_03C0, // 0x1002C: ret
            0x5280_03C0, // 0x10030: mov w0, #30
            0xD65F_03C0, // 0x10034: ret
            0xD503_201F, // 0x10038: nop
            0xD503_201F, // 0x1003C: nop
            0xD503_201F, // 0x10040: nop
            0x5280_0000, // 0x10044: mov w0, #0
            0xD65F_03C0, // 0x10048: ret
        ];
        // Fix ldrsw x16, [x17, x0, lsl #2]: bit31..22 = 10_111_000_10 (0xB8A0) | Rm=0 (x0) | opt=011 S=1 10 | Rn=17 | Rt=16
        words[4] = 0xB8A0_7A30;
        // Relative to adr base 0x10014: cases at 0x10020 (+0x0c), 0x10028 (+0x14), 0x10030 (+0x1c)
        let mut raw = Vec::new();
        for w in words {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        for rel in [0x0Ci32, 0x14i32, 0x1Ci32] {
            raw.extend_from_slice(&rel.to_le_bytes());
        }
        let analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
            }),
        )
        .unwrap();
        let targets: Vec<u64> = analysis
            .outgoing(0x1001C, 0x10020)
            .iter()
            .filter(|r| r.kind == ReferenceKind::Branch)
            .map(|r| r.to)
            .collect();
        assert_eq!(targets, vec![0x10020, 0x10028, 0x10030]);
        let func = analysis.function(0x10000).unwrap();
        let graph = Graph::for_pseudocode(&analysis, func).unwrap();
        let br_idx = graph
            .nodes
            .iter()
            .position(|n| {
                analysis.instructions[n.instructions.clone()]
                    .iter()
                    .any(|i| i.address == 0x1001C)
            })
            .unwrap();
        let edge_addrs: Vec<u64> = graph
            .edges
            .iter()
            .filter(|e| e.from == br_idx && matches!(e.kind, EdgeKind::Jump))
            .map(|e| graph.nodes[e.to].address)
            .collect();
        assert_eq!(edge_addrs, vec![0x10020, 0x10028, 0x10030]);
    }

    #[test]
    fn redecode_patched_updates_disassembly_and_reverts_cleanly() {
        use zeus_core::patch::PatchLayer;

        // Raw ARM64: mov x0, #1; ret (two 4-byte instructions at 0x10000)
        let original: Arc<[u8]> = Arc::from([
            0x20, 0x00, 0x80, 0xD2, // mov x0, #1
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ]);
        let mut analysis = Analysis::analyze(
            Arc::clone(&original),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
            }),
        )
        .unwrap();
        assert_eq!(analysis.instructions[0].mnemonic, "mov");

        let mut layer = PatchLayer::new();
        layer
            .record(
                &original,
                0,
                Some(0x10000),
                vec![0x1F, 0x20, 0x03, 0xD5],
                "nop first insn",
            )
            .unwrap();
        let patched: Arc<[u8]> = Arc::from(layer.apply_to(&original));
        let changed = layer.active_ranges();
        analysis.redecode_patched(patched, &changed);
        assert_eq!(analysis.instructions[0].mnemonic, "nop");
        assert_eq!(analysis.bytes_at(0x10000, 4), &[0x1F, 0x20, 0x03, 0xD5]);

        // Reverting back to original bytes re-decodes back to `mov`.
        analysis.redecode_patched(Arc::clone(&original), &changed);
        assert_eq!(analysis.instructions[0].mnemonic, "mov");
    }

    #[test]
    fn code_and_data_typing_and_on_demand_decoding_work() {
        let mut raw = vec![
            0x20, 0x00, 0x80, 0xD2, // 0x10000: mov x0, #1
            0xC0, 0x03, 0x5F, 0xD6, // 0x10004: ret
            0x78, 0x56, 0x34, 0x12, // 0x10008: data word 0x12345678
        ];
        raw.extend_from_slice(&[0x1F, 0x20, 0x03, 0xD5]); // 0x1000C: nop
        let mut analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
            }),
        )
        .unwrap();

        assert!(analysis.define_data(0x10008, 4));
        let idx = analysis.instruction_index(0x10008).unwrap();
        assert_eq!(analysis.instructions[idx].mnemonic, "dd");
        assert_eq!(analysis.instructions[idx].operands, "0x12345678");
        assert_eq!(analysis.data_overrides.get(&0x10008), Some(&4));

        assert!(analysis.undefine_at(0x10008));
        assert!(analysis.data_overrides.is_empty());
        let idx = analysis.instruction_index(0x10008).unwrap();
        assert_eq!(analysis.instructions[idx].mnemonic, ".byte");

        assert!(analysis.define_code(0x10000, 4, Some("entry_user".into())));
        assert_eq!(
            analysis.function(0x10000).map(|f| f.name.as_str()),
            Some("entry_user")
        );

        // Simulate clearing trailing decoded instructions, then ensure_decoded_at restores them.
        analysis.instructions.retain(|ins| ins.address < 0x1000C);
        assert!(analysis.instruction_index(0x1000C).is_none());
        assert!(analysis.ensure_decoded_at(0x1000C, 16));
        assert_eq!(
            analysis
                .instruction_index(0x1000C)
                .map(|i| analysis.instructions[i].mnemonic.as_str()),
            Some("nop")
        );
    }

    #[test]
    fn redecode_patched_localizes_large_section_patches() {
        use zeus_core::patch::PatchLayer;

        // 256 KiB ARM64 section (> 65_536 B triggers localized window redecode)
        let mut raw = Vec::with_capacity(65_536 * 4);
        for _ in 0..65_536 {
            raw.extend_from_slice(&[0x1F, 0x20, 0x03, 0xD5]); // nop
        }
        let original: Arc<[u8]> = Arc::from(raw);
        let mut analysis = Analysis::analyze(
            Arc::clone(&original),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
            }),
        )
        .unwrap();
        assert_eq!(analysis.instructions.len(), 65_536);

        let mut layer = PatchLayer::new();
        layer
            .record(
                &original,
                0x20000,
                Some(0x30000),
                vec![0xC0, 0x03, 0x5F, 0xD6], // ret
                "patch ret in large section",
            )
            .unwrap();
        let patched: Arc<[u8]> = Arc::from(layer.apply_to(&original));
        analysis.redecode_patched(patched, &layer.active_ranges());

        let hit = analysis.instruction_index(0x30000).unwrap();
        assert_eq!(analysis.instructions[hit].mnemonic, "ret");
        let prev = analysis.instruction_index(0x2FFFC).unwrap();
        assert_eq!(analysis.instructions[prev].mnemonic, "nop");
        let next = analysis.instruction_index(0x30004).unwrap();
        assert_eq!(analysis.instructions[next].mnemonic, "nop");
    }

    #[test]
    fn struct_overlay_emits_typed_field_rows_and_clears_cleanly() {
        let mut lib = zeus_types::TypeLibrary::default();
        lib.load_c_header("struct pkt { uint32_t magic; uint16_t len; uint16_t flags; };")
            .unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&0xDEADBEEF_u32.to_le_bytes());
        raw.extend_from_slice(&0x0040_u16.to_le_bytes());
        raw.extend_from_slice(&0x0001_u16.to_le_bytes());
        raw.extend_from_slice(&0xCAFEBABE_u32.to_le_bytes());
        raw.extend_from_slice(&0x0080_u16.to_le_bytes());
        raw.extend_from_slice(&0x0002_u16.to_le_bytes());
        let mut analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
            }),
        )
        .unwrap();

        let emitted = analysis
            .define_struct_overlay(0x10000, "pkt", 2, &lib)
            .unwrap();
        assert_eq!(emitted, 6);
        assert_eq!(
            analysis.struct_overlays.get(&0x10000),
            Some(&StructOverlay {
                type_name: "pkt".into(),
                count: 2
            })
        );
        let idx0 = analysis.instruction_index(0x10000).unwrap();
        assert!(analysis.instructions[idx0].operands.contains("0xDEADBEEF"));
        assert!(
            analysis.instructions[idx0]
                .operands
                .contains("pkt[0].magic")
        );
        let idx5 = analysis.instruction_index(0x1000E).unwrap();
        assert!(
            analysis.instructions[idx5]
                .operands
                .contains("pkt[1].flags")
        );

        assert!(analysis.undefine_at(0x10000));
        assert!(analysis.struct_overlays.is_empty());
        let idx0_after = analysis.instruction_index(0x10000).unwrap();
        assert_eq!(analysis.instructions[idx0_after].mnemonic, ".byte");
    }
}
