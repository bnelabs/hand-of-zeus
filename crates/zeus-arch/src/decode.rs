use crate::structured::{CondCode, StructuredInsn};
use crate::{arm64, armv7, hexagon, mips_avr, riscv, sleigh_registry, x86};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, sync::Arc};
use zeus_core::arch::{Architecture, Endian, Layout};
use zeus_sleigh::{SleighEngine, SleighFlow};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Flow {
    Linear,
    Call,
    Conditional,
    Jump,
    Return,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SleighPayload {
    pub endian: Endian,
    pub context: u32,
    pub delay_slots: u8,
    pub len: u8,
    pub bytes: [u8; 16],
}

impl SleighPayload {
    #[inline]
    pub fn from_slice(endian: Endian, context: u32, delay_slots: u8, raw: &[u8]) -> Self {
        let copy_len = raw.len().min(16);
        let mut bytes = [0u8; 16];
        bytes[..copy_len].copy_from_slice(&raw[..copy_len]);
        Self {
            endian,
            context,
            delay_slots,
            len: copy_len as u8,
            bytes,
        }
    }

    #[inline]
    pub fn as_bytes(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len.min(16))]
    }
}

pub const PKT_START: u8 = 1 << 0;
pub const PKT_END: u8 = 1 << 1;
pub const PKT_DUPLEX: u8 = 1 << 2;
pub const PKT_ENDLOOP0: u8 = 1 << 3;
pub const PKT_ENDLOOP1: u8 = 1 << 4;

pub const COMPACT_FLOW_MASK: u8 = 0x07;
pub const COMPACT_HAS_TARGET: u8 = 1 << 3;
pub const COMPACT_HAS_DATA_TARGET: u8 = 1 << 4;
pub const COMPACT_INVALID: u8 = 1 << 5;
pub const COMPACT_DELAY_SLOT: u8 = 1 << 6;
pub const COMPACT_INDIRECT: u8 = 1 << 7;

/// Compact 24-byte instruction index entry with zero heap allocations.
/// Full mnemonic/operands/StructuredInsn are decoded on demand from mapped bytes.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct CompactInsn {
    pub address: u64,
    pub target_or_data: u64,
    pub file_offset: u32,
    pub size: u8,
    pub flags: u8,
    pub packet_flags: u8,
    pub aux: u8,
}

impl CompactInsn {
    #[inline]
    pub const fn encode_flow(flow: Flow) -> u8 {
        match flow {
            Flow::Linear => 0,
            Flow::Call => 1,
            Flow::Conditional => 2,
            Flow::Jump => 3,
            Flow::Return => 4,
        }
    }

    #[inline]
    pub const fn flow(self) -> Flow {
        match self.flags & COMPACT_FLOW_MASK {
            1 => Flow::Call,
            2 => Flow::Conditional,
            3 => Flow::Jump,
            4 => Flow::Return,
            _ => Flow::Linear,
        }
    }

    #[inline]
    pub const fn target(self) -> Option<u64> {
        if (self.flags & COMPACT_HAS_TARGET) != 0 {
            Some(self.target_or_data)
        } else {
            None
        }
    }

    #[inline]
    pub const fn data_target(self) -> Option<u64> {
        if (self.flags & COMPACT_HAS_DATA_TARGET) != 0 && (self.flags & COMPACT_HAS_TARGET) == 0 {
            Some(self.target_or_data)
        } else {
            None
        }
    }

    #[inline]
    pub const fn has_dual_target(self) -> bool {
        (self.flags & (COMPACT_HAS_TARGET | COMPACT_HAS_DATA_TARGET))
            == (COMPACT_HAS_TARGET | COMPACT_HAS_DATA_TARGET)
    }

    #[inline]
    pub const fn is_invalid(self) -> bool {
        (self.flags & COMPACT_INVALID) != 0
    }

    #[inline]
    pub const fn is_indirect(self) -> bool {
        (self.flags & COMPACT_INDIRECT) != 0
    }

    #[inline]
    pub const fn delay_slots(self) -> u8 {
        if (self.flags & COMPACT_DELAY_SLOT) != 0 {
            1
        } else {
            0
        }
    }

    pub fn from_instruction(insn: &Instruction, file_offset: u32) -> (Self, Option<u64>) {
        let mut flags = Self::encode_flow(insn.flow);
        let mut target_or_data = 0u64;
        let mut overflow_data = None;
        if let Some(t) = insn.target {
            flags |= COMPACT_HAS_TARGET;
            target_or_data = t;
            if let Some(dt) = insn.data_target {
                flags |= COMPACT_HAS_DATA_TARGET;
                overflow_data = Some(dt);
            }
        } else if let Some(dt) = insn.data_target {
            flags |= COMPACT_HAS_DATA_TARGET;
            target_or_data = dt;
        }
        if insn.mnemonic == ".byte" {
            flags |= COMPACT_INVALID;
        }
        if insn.delay_slots() != 0 {
            flags |= COMPACT_DELAY_SLOT;
        }
        if matches!(insn.flow, Flow::Jump | Flow::Call)
            && insn.target.is_none()
            && !insn.operands.trim().is_empty()
        {
            flags |= COMPACT_INDIRECT;
        }
        (
            Self {
                address: insn.address,
                target_or_data,
                file_offset,
                size: insn.size,
                flags,
                packet_flags: insn.packet_flags,
                aux: 0,
            },
            overflow_data,
        )
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Instruction {
    pub address: u64,
    pub size: u8,
    pub mnemonic: String,
    pub operands: String,
    pub flow: Flow,
    pub target: Option<u64>,
    pub data_target: Option<u64>,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub delay_slots: u8,
    #[serde(default, skip_serializing_if = "is_zero_u8")]
    pub packet_flags: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sleigh: Option<SleighPayload>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structured: Option<StructuredInsn>,
}

fn is_zero_u8(v: &u8) -> bool {
    *v == 0
}

impl Instruction {
    pub fn delay_slots(&self) -> u8 {
        self.sleigh
            .as_ref()
            .map_or(self.delay_slots, |s| s.delay_slots.max(self.delay_slots))
    }
}

/// 100% pure-Rust multi-architecture instruction decoder (zero external C libraries).
pub struct Decoder {
    architecture: Architecture,
    endian: Endian,
    code_endian: Endian,
    invalid_stride: usize,
    custom_sleigh: Option<Arc<SleighEngine>>,
    context: u32,
    thumb_it_remaining: u8,
    thumb_it_conds: [Option<CondCode>; 4],
    hexagon_state: hexagon::HexagonPacketState,
}

impl Decoder {
    pub fn new(architecture: Architecture, endian: Endian) -> Result<Self, String> {
        let invalid_stride = match architecture {
            Architecture::Arm64
            | Architecture::Arm
            | Architecture::Mips32
            | Architecture::Mips64
            | Architecture::PowerPc32
            | Architecture::PowerPc64
            | Architecture::Sparc32
            | Architecture::Sparc64
            | Architecture::Hexagon
            | Architecture::CellSpu
            | Architecture::GtmMcs => 4,
            Architecture::Thumb
            | Architecture::RiscV32
            | Architecture::RiscV64
            | Architecture::Avr
            | Architecture::M68k
            | Architecture::SuperH
            | Architecture::TriCore
            | Architecture::PowerPcVle
            | Architecture::Rh850
            | Architecture::Hcs12
            | Architecture::C166
            | Architecture::Rx
            | Architecture::S390x
            | Architecture::TiC28x => 2,
            Architecture::X86
            | Architecture::X86_64
            | Architecture::Mos6502
            | Architecture::Wdc65816
            | Architecture::Z80
            | Architecture::Sm83
            | Architecture::Xtensa
            | Architecture::Mcs51
            | Architecture::Wasm
            | Architecture::Rl78 => 1,
            Architecture::Ebpf => 8,
            Architecture::Other(cpu) => {
                return Err(format!(
                    "CPU 0x{cpu:X} has no supported pure-Rust instruction decoder."
                ));
            }
        };
        if !matches!(
            architecture,
            Architecture::Arm64
                | Architecture::Arm
                | Architecture::Thumb
                | Architecture::X86
                | Architecture::X86_64
                | Architecture::RiscV32
                | Architecture::RiscV64
                | Architecture::Mips32
                | Architecture::Mips64
                | Architecture::Avr
        ) && sleigh_registry::engine_for(architecture).is_none()
        {
            return Err(format!(
                "{} declarative ISA pack is not yet registered.",
                architecture.label()
            ));
        }
        let context = if architecture == Architecture::PowerPcVle {
            1
        } else {
            0
        };
        Ok(Self {
            architecture,
            endian,
            code_endian: endian,
            invalid_stride,
            custom_sleigh: None,
            context,
            thumb_it_remaining: 0,
            thumb_it_conds: [None; 4],
            hexagon_state: hexagon::HexagonPacketState::default(),
        })
    }

    pub fn with_code_endian(mut self, code_endian: Endian) -> Self {
        self.code_endian = code_endian;
        self
    }

    pub fn for_layout(layout: &Layout, architecture: Architecture) -> Result<Self, String> {
        Self::new(architecture, layout.endian).map(|d| d.with_code_endian(layout.code_endian()))
    }

    pub fn with_custom_sleigh(
        architecture: Architecture,
        endian: Endian,
        engine: Arc<SleighEngine>,
    ) -> Self {
        let invalid_stride = usize::from(engine.spec.alignment.max(1));
        Self {
            architecture,
            endian,
            code_endian: endian,
            invalid_stride,
            custom_sleigh: Some(engine),
            context: 0,
            thumb_it_remaining: 0,
            thumb_it_conds: [None; 4],
            hexagon_state: hexagon::HexagonPacketState::default(),
        }
    }

    pub fn architecture(&self) -> Architecture {
        self.architecture
    }

    pub fn invalid_stride(&self) -> usize {
        self.invalid_stride
    }

    /// Preserve known instruction boundaries when a constructor is unavailable.
    pub fn undecoded_width(&self, bytes: &[u8]) -> usize {
        let width = match (
            self.architecture,
            self.endian,
            self.custom_sleigh.is_none(),
            bytes.first(),
        ) {
            (Architecture::TriCore, Endian::Little, true, Some(byte)) if byte & 1 != 0 => 4,
            (Architecture::PowerPcVle, Endian::Big, true, Some(byte))
                if matches!(byte >> 4, 1 | 3 | 5 | 7) =>
            {
                4
            }
            (Architecture::Xtensa, Endian::Little, true, Some(byte)) => {
                if *byte == 0x00 {
                    1
                } else {
                    match byte & 0x0F {
                        0..=7 => 3,
                        8..=13 => 2,
                        _ => 1,
                    }
                }
            }
            _ => self.invalid_stride,
        };
        width.min(bytes.len())
    }

    pub fn context(&self) -> u32 {
        self.context
    }

    pub fn set_context(&mut self, context: u32) {
        self.context = context;
    }

    /// Decode a single instruction at `address` from the head of `bytes`.
    pub fn decode_one(&mut self, bytes: &[u8], address: u64) -> Option<Instruction> {
        if bytes.is_empty() {
            return None;
        }
        if self.custom_sleigh.is_none() && self.architecture == Architecture::Wasm {
            return crate::wasm::decode_one(bytes, address);
        }
        if self.custom_sleigh.is_none() && self.architecture == Architecture::Hexagon {
            return crate::hexagon::decode_one(bytes, address, &mut self.hexagon_state);
        }
        if let Some(engine) = self
            .custom_sleigh
            .as_deref()
            .or_else(|| sleigh_registry::engine_for(self.architecture))
        {
            let ctx_in = self.context;
            if let Some(decoded) = engine.decode(bytes, address, Some(self.endian), ctx_in) {
                self.context = decoded.context_out;
                let byte_size = usize::from(decoded.size);
                let raw_bytes = bytes.get(..byte_size)?;
                let unit = self.architecture.address_unit_bytes().max(1);
                let addr_size = decoded.size / unit;
                return Some(Instruction {
                    address,
                    size: addr_size,
                    mnemonic: decoded.mnemonic,
                    operands: decoded.operands,
                    flow: match decoded.flow {
                        SleighFlow::Linear => Flow::Linear,
                        SleighFlow::Call => Flow::Call,
                        SleighFlow::Conditional => Flow::Conditional,
                        SleighFlow::Jump => Flow::Jump,
                        SleighFlow::Return => Flow::Return,
                    },
                    target: decoded.target,
                    data_target: decoded.data_target,
                    delay_slots: decoded.delay_slots,
                    packet_flags: 0,
                    sleigh: Some(SleighPayload::from_slice(
                        self.endian,
                        ctx_in,
                        decoded.delay_slots,
                        raw_bytes,
                    )),
                    structured: None,
                });
            }
            if self.architecture == Architecture::Xtensa {
                return crate::xtensa::decode_fallback(bytes, address);
            }
            return None;
        }
        match self.architecture {
            Architecture::X86 | Architecture::X86_64 => {
                x86::decode_one(self.architecture, bytes, address)
            }
            Architecture::Arm64 => arm64::decode_one(self.endian, bytes, address),
            Architecture::Arm | Architecture::Thumb => {
                let mut insn =
                    armv7::decode_one(self.architecture, self.code_endian, bytes, address)?;
                if self.architecture == Architecture::Thumb {
                    let mnem = insn.mnemonic.trim_end_matches(".w");
                    if mnem.starts_with("it")
                        && (2..=5).contains(&mnem.len())
                        && mnem.as_bytes()[2..].iter().all(|&b| b == b't' || b == b'e')
                    {
                        let count = mnem.len() - 1;
                        self.thumb_it_remaining = count as u8;
                        self.thumb_it_conds = [None; 4];
                        if let Some(base_cond) = CondCode::from_suffix(&insn.operands) {
                            let inv = base_cond.invert();
                            self.thumb_it_conds[0] = Some(base_cond);
                            for (i, &ch) in mnem.as_bytes()[2..].iter().enumerate() {
                                self.thumb_it_conds[i + 1] =
                                    Some(if ch == b't' { base_cond } else { inv });
                            }
                        }
                    } else if self.thumb_it_remaining > 0 {
                        let used = self.thumb_it_conds.iter().position(|c| c.is_some());
                        let cond_slot = used.and_then(|idx| self.thumb_it_conds[idx].take());
                        self.thumb_it_remaining -= 1;
                        if let (Some(cond), Some(s)) = (cond_slot, insn.structured.as_mut()) {
                            s.prefixes.cond = Some(cond);
                            s.prefixes.it_predicated = true;
                        }
                        if insn.flow == Flow::Return
                            || (insn.flow == Flow::Jump && insn.target.is_none())
                        {
                            insn.flow = Flow::Linear;
                        } else if insn.flow == Flow::Jump && insn.target.is_some() {
                            insn.flow = Flow::Conditional;
                        }
                    }
                }
                Some(insn)
            }
            Architecture::RiscV32 | Architecture::RiscV64 => {
                riscv::decode_one(self.architecture, bytes, address)
            }
            Architecture::Mips32 | Architecture::Mips64 => {
                if self.context == 1 {
                    mips_avr::decode_mips16e(self.endian, bytes, address)
                } else {
                    mips_avr::decode_mips(self.endian, bytes, address)
                }
            }
            Architecture::Avr => mips_avr::decode_avr(bytes, address),
            _ => None,
        }
    }

    /// Linearly decode a code section up to `limit` total entries in `output`.
    pub fn section(
        &mut self,
        code: &[u8],
        base: u64,
        limit: usize,
        output: &mut Vec<Instruction>,
    ) -> bool {
        self.thumb_it_remaining = 0;
        self.thumb_it_conds = [None; 4];
        self.hexagon_state = hexagon::HexagonPacketState::default();
        let unit = usize::from(self.architecture.address_unit_bytes().max(1));
        let is_xtensa = self.architecture == Architecture::Xtensa;
        let mut xtensa_sync: std::collections::BTreeSet<usize> = std::collections::BTreeSet::new();
        let mut offset = 0;
        while offset < code.len() && output.len() < limit {
            let address = base + (offset / unit) as u64;
            let next_sync = if is_xtensa {
                xtensa_sync.range((offset + 1)..).next().copied()
            } else {
                None
            };
            if let Some(mut insn) = self.decode_one(&code[offset..], address)
                && insn.size > 0
                && usize::from(insn.size) * unit <= code.len() - offset
            {
                let byte_len = usize::from(insn.size) * unit;
                if let Some(sync_off) = next_sync
                    && offset + byte_len > sync_off
                {
                    let pad_len = (sync_off - offset).min(usize::from(u8::MAX));
                    let operands = code[offset..offset + pad_len]
                        .iter()
                        .map(|byte| format!("0x{byte:02X}"))
                        .collect::<Vec<_>>()
                        .join(", ");
                    output.push(Instruction {
                        address,
                        size: (pad_len / unit).max(1) as u8,
                        mnemonic: ".byte".into(),
                        operands,
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                        delay_slots: 0,
                        packet_flags: 0,
                        sleigh: None,
                        structured: None,
                    });
                    offset += pad_len;
                    continue;
                }
                if is_xtensa
                    && matches!(insn.flow, Flow::Jump | Flow::Conditional | Flow::Call)
                    && let Some(t) = insn.target
                    && t > address
                    && let Some(rel) = t.checked_sub(base)
                    && let Ok(rel_off) = usize::try_from(rel)
                    && rel_off * unit < code.len()
                {
                    xtensa_sync.insert(rel_off * unit);
                }
                if insn.operands.capacity() > insn.operands.len() + 8 {
                    insn.operands.shrink_to_fit();
                }
                output.push(insn);
                offset += byte_len;
            } else {
                self.thumb_it_remaining = 0;
                self.thumb_it_conds = [None; 4];
                self.hexagon_state = hexagon::HexagonPacketState::default();
                let mut byte_len = self.undecoded_width(&code[offset..]);
                if let Some(sync_off) = next_sync
                    && offset + byte_len > sync_off
                {
                    byte_len = (sync_off - offset).max(1);
                }
                let operands = code[offset..offset + byte_len]
                    .iter()
                    .map(|byte| format!("0x{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(", ");
                output.push(Instruction {
                    address,
                    size: (byte_len / unit).max(1) as u8,
                    mnemonic: ".byte".into(),
                    operands,
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                    delay_slots: 0,
                    packet_flags: 0,
                    sleigh: None,
                    structured: None,
                });
                offset += byte_len;
            }
        }
        offset == code.len()
    }

    /// Linearly decode a code section into compact 24-byte `CompactInsn` records with zero heap allocations
    /// for x86/x86_64 and ARM64, falling back to projecting `decode_one` on other ISAs.
    #[allow(clippy::too_many_arguments)]
    pub fn decode_compact_section(
        &mut self,
        code: &[u8],
        base: u64,
        base_file_offset: u32,
        limit: usize,
        output: &mut Vec<CompactInsn>,
        extra_data_targets: &mut BTreeMap<u64, u64>,
        adrp_refs: &mut Vec<(u64, u64)>,
    ) -> bool {
        if self.custom_sleigh.is_none() {
            match self.architecture {
                Architecture::X86 | Architecture::X86_64 => {
                    return x86::decode_compact_section(
                        self.architecture,
                        code,
                        base,
                        base_file_offset,
                        limit,
                        output,
                    );
                }
                Architecture::Arm64 => {
                    return arm64::decode_compact_section(
                        self.endian,
                        code,
                        base,
                        base_file_offset,
                        limit,
                        output,
                        adrp_refs,
                    );
                }
                _ => {}
            }
        }
        self.thumb_it_remaining = 0;
        self.thumb_it_conds = [None; 4];
        self.hexagon_state = hexagon::HexagonPacketState::default();
        let unit = usize::from(self.architecture.address_unit_bytes().max(1));
        let mut offset = 0usize;
        while offset < code.len() && output.len() < limit {
            let address = base + (offset / unit) as u64;
            let foff = base_file_offset.saturating_add(offset as u32);
            if let Some(insn) = self.decode_one(&code[offset..], address)
                && insn.size > 0
                && usize::from(insn.size) * unit <= code.len() - offset
            {
                let byte_len = usize::from(insn.size) * unit;
                let (compact, overflow) = CompactInsn::from_instruction(&insn, foff);
                if let Some(dt) = overflow {
                    extra_data_targets.insert(address, dt);
                }
                output.push(compact);
                offset += byte_len;
            } else {
                self.thumb_it_remaining = 0;
                self.thumb_it_conds = [None; 4];
                self.hexagon_state = hexagon::HexagonPacketState::default();
                let byte_len = self.undecoded_width(&code[offset..]);
                output.push(CompactInsn {
                    address,
                    target_or_data: 0,
                    file_offset: foff,
                    size: (byte_len / unit).max(1) as u8,
                    flags: CompactInsn::encode_flow(Flow::Linear) | COMPACT_INVALID,
                    packet_flags: 0,
                    aux: 0,
                });
                offset += byte_len;
            }
        }
        offset == code.len()
    }
}

pub fn immediate(text: &str) -> Option<u64> {
    let text = text.trim().trim_start_matches(['#', '$', '+']).trim();
    if let Some(hex) = text.strip_prefix("0x").or_else(|| text.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        text.parse().ok()
    }
}

pub fn signed_immediate(text: &str) -> Option<i64> {
    let text = text.trim().trim_start_matches(['#', '$']).trim();
    if let Some(negative) = text.strip_prefix('-') {
        i64::try_from(-i128::from(immediate(negative)?)).ok()
    } else {
        i64::try_from(immediate(text)?).ok()
    }
}

/// Split a decoded operand list without splitting a memory expression or register list.
pub fn split_operands(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (index, ch) in text.char_indices() {
        match ch {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(text[start..index].trim());
                start = index + 1;
            }
            _ => {}
        }
    }
    if !text.trim().is_empty() {
        parts.push(text[start..].trim());
    }
    parts
}

pub(crate) fn arm_address_target(
    architecture: Architecture,
    mnemonic: &str,
    operands: &str,
    address: u64,
) -> Option<u64> {
    let mut args = operands.split(',').map(str::trim);
    args.next()?;
    let offset = match (mnemonic.trim_end_matches(".w"), args.next()?) {
        ("adr", offset) => signed_immediate(offset)?,
        ("add" | "addw", "pc") => signed_immediate(args.next()?)?,
        ("sub" | "subw", "pc") => signed_immediate(args.next()?)?.checked_neg()?,
        _ => return None,
    };
    if args.next().is_some() {
        return None;
    }
    let pc = match architecture {
        Architecture::Thumb => address.checked_add(4)? & !3,
        Architecture::Arm => address.checked_add(8)?,
        _ => return None,
    };
    pc.checked_add_signed(offset)
}

/// Zero out relocatable / link-time-variant displacements and branch targets in raw
/// instruction bytes, returning `(masked_bytes, wildcard_byte_mask)`.
pub fn mask_relocatable_bytes(
    architecture: Architecture,
    bytes: &[u8],
    address: u64,
    is_external_branch: bool,
) -> (Vec<u8>, Vec<bool>) {
    match architecture {
        Architecture::X86 | Architecture::X86_64 => {
            x86::mask_relocatable_x86(architecture, bytes, address, is_external_branch)
        }
        Architecture::Arm64 => {
            let mut masked = bytes.to_vec();
            let mut wildcards = vec![false; masked.len()];
            if masked.len() >= 4 {
                let raw: [u8; 4] = [masked[0], masked[1], masked[2], masked[3]];
                let orig = u32::from_le_bytes(raw);
                let mut patched = orig;
                if (orig & 0x7c00_0000) == 0x1400_0000 {
                    // B / BL imm26
                    patched &= 0xfc00_0000;
                } else if (orig & 0x1f00_0000) == 0x1000_0000 {
                    // ADR / ADRP immlo + immhi
                    patched &= 0x9f00_001f;
                } else if (orig & 0x3b00_0000) == 0x1800_0000 {
                    // LDR / PRFM literal imm19
                    patched &= 0xff00_001f;
                } else if is_external_branch
                    && ((orig & 0xff00_0010) == 0x5400_0000 || (orig & 0x7e00_0000) == 0x3400_0000)
                {
                    // B.cond / CBZ / CBNZ external branch imm19
                    patched &= 0xff00_001f;
                } else if is_external_branch && (orig & 0x7e00_0000) == 0x3600_0000 {
                    // TBZ / TBNZ external branch imm14
                    patched &= 0xfff8_001f;
                }
                if patched != orig {
                    let pbytes = patched.to_le_bytes();
                    for i in 0..4 {
                        if pbytes[i] != raw[i] || (patched ^ orig) >> (i * 8) & 0xff != 0 {
                            wildcards[i] = true;
                        }
                    }
                    masked[..4].copy_from_slice(&pbytes);
                }
            }
            (masked, wildcards)
        }
        _ => {
            let masked = bytes.to_vec();
            let wildcards = vec![false; masked.len()];
            (masked, wildcards)
        }
    }
}

#[cfg(test)]
mod compact_tests {
    use super::CompactInsn;

    #[test]
    fn compact_insn_is_24_bytes() {
        assert_eq!(std::mem::size_of::<CompactInsn>(), 24);
    }
}
