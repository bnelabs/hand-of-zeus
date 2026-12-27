#![forbid(unsafe_code)]

use crate::decode::{Flow, Instruction};

struct ByteCursor<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> ByteCursor<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, pos: 0 }
    }

    fn read_u8(&mut self) -> Option<u8> {
        let b = *self.bytes.get(self.pos)?;
        self.pos += 1;
        Some(b)
    }

    fn read_bytes(&mut self, len: usize) -> Option<&'a [u8]> {
        let end = self.pos.checked_add(len)?;
        let slice = self.bytes.get(self.pos..end)?;
        self.pos = end;
        Some(slice)
    }

    fn read_leb_u32(&mut self) -> Option<u32> {
        let mut res = 0u32;
        for shift in (0..35).step_by(7) {
            let b = self.read_u8()?;
            if shift == 28 && (b & 0xF0) != 0 {
                return None;
            }
            res |= u32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                return Some(res);
            }
        }
        None
    }

    fn read_leb_i32(&mut self) -> Option<i32> {
        let mut res = 0i32;
        for shift in (0..35).step_by(7) {
            let b = self.read_u8()?;
            res |= i32::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                if shift < 25 && (b & 0x40) != 0 {
                    res |= !0i32 << (shift + 7);
                }
                return Some(res);
            }
        }
        None
    }

    fn read_leb_i64(&mut self) -> Option<i64> {
        let mut res = 0i64;
        for shift in (0..70).step_by(7) {
            let b = self.read_u8()?;
            res |= i64::from(b & 0x7F) << shift;
            if (b & 0x80) == 0 {
                if shift < 57 && (b & 0x40) != 0 {
                    res |= !0i64 << (shift + 7);
                }
                return Some(res);
            }
        }
        None
    }

    fn read_blocktype(&mut self) -> Option<String> {
        let first = *self.bytes.get(self.pos)?;
        match first {
            0x40 => {
                self.pos += 1;
                Some("void".into())
            }
            0x7F => {
                self.pos += 1;
                Some("i32".into())
            }
            0x7E => {
                self.pos += 1;
                Some("i64".into())
            }
            0x7D => {
                self.pos += 1;
                Some("f32".into())
            }
            0x7C => {
                self.pos += 1;
                Some("f64".into())
            }
            0x7B => {
                self.pos += 1;
                Some("v128".into())
            }
            0x70 => {
                self.pos += 1;
                Some("funcref".into())
            }
            0x6F => {
                self.pos += 1;
                Some("externref".into())
            }
            _ => {
                let raw = self.read_leb_i64()?;
                Some(format!("type={raw}"))
            }
        }
    }

    fn read_memarg(&mut self) -> Option<String> {
        let align_raw = self.read_leb_u32()?;
        let mem_idx = if (align_raw & 0x40) != 0 {
            self.read_leb_u32()?
        } else {
            0
        };
        let align = align_raw & 0x3F;
        let offset = self.read_leb_u32()?;
        if mem_idx == 0 {
            Some(format!("align={align}, offset={offset}"))
        } else {
            Some(format!("align={align}, offset={offset}, mem={mem_idx}"))
        }
    }
}

fn decode_simd_128(
    sub: u32,
    cur: &mut ByteCursor<'_>,
    operands: &mut String,
) -> Option<&'static str> {
    match sub {
        0x00 => {
            *operands = cur.read_memarg()?;
            Some("v128.load")
        }
        0x01 => {
            *operands = cur.read_memarg()?;
            Some("v128.load8x8_s")
        }
        0x02 => {
            *operands = cur.read_memarg()?;
            Some("v128.load8x8_u")
        }
        0x03 => {
            *operands = cur.read_memarg()?;
            Some("v128.load16x4_s")
        }
        0x04 => {
            *operands = cur.read_memarg()?;
            Some("v128.load16x4_u")
        }
        0x05 => {
            *operands = cur.read_memarg()?;
            Some("v128.load32x2_s")
        }
        0x06 => {
            *operands = cur.read_memarg()?;
            Some("v128.load32x2_u")
        }
        0x07 => {
            *operands = cur.read_memarg()?;
            Some("v128.load8_splat")
        }
        0x08 => {
            *operands = cur.read_memarg()?;
            Some("v128.load16_splat")
        }
        0x09 => {
            *operands = cur.read_memarg()?;
            Some("v128.load32_splat")
        }
        0x0A => {
            *operands = cur.read_memarg()?;
            Some("v128.load64_splat")
        }
        0x0B => {
            *operands = cur.read_memarg()?;
            Some("v128.store")
        }
        0x0C => {
            let raw = cur.read_bytes(16)?;
            let lo = u64::from_le_bytes(raw[..8].try_into().ok()?);
            let hi = u64::from_le_bytes(raw[8..].try_into().ok()?);
            *operands = format!("0x{lo:016x}, 0x{hi:016x}");
            Some("v128.const")
        }
        0x0D => {
            let raw = cur.read_bytes(16)?;
            *operands = raw.iter().map(u8::to_string).collect::<Vec<_>>().join(", ");
            Some("i8x16.shuffle")
        }
        0x0E => Some("i8x16.swizzle"),
        0x0F => Some("i8x16.splat"),
        0x10 => Some("i16x8.splat"),
        0x11 => Some("i32x4.splat"),
        0x12 => Some("i64x2.splat"),
        0x13 => Some("f32x4.splat"),
        0x14 => Some("f64x2.splat"),
        0x15..=0x22 => {
            let lane = cur.read_u8()?;
            *operands = lane.to_string();
            Some(match sub {
                0x15 => "i8x16.extract_lane_s",
                0x16 => "i8x16.extract_lane_u",
                0x17 => "i8x16.replace_lane",
                0x18 => "i16x8.extract_lane_s",
                0x19 => "i16x8.extract_lane_u",
                0x1A => "i16x8.replace_lane",
                0x1B => "i32x4.extract_lane",
                0x1C => "i32x4.replace_lane",
                0x1D => "i64x2.extract_lane",
                0x1E => "i64x2.replace_lane",
                0x1F => "f32x4.extract_lane",
                0x20 => "f32x4.replace_lane",
                0x21 => "f64x2.extract_lane",
                _ => "f64x2.replace_lane",
            })
        }
        0x23 => Some("i8x16.eq"),
        0x24 => Some("i8x16.ne"),
        0x25 => Some("i8x16.lt_s"),
        0x26 => Some("i8x16.lt_u"),
        0x27 => Some("i8x16.gt_s"),
        0x28 => Some("i8x16.gt_u"),
        0x29 => Some("i8x16.le_s"),
        0x2A => Some("i8x16.le_u"),
        0x2B => Some("i8x16.ge_s"),
        0x2C => Some("i8x16.ge_u"),
        0x2D => Some("i16x8.eq"),
        0x2E => Some("i16x8.ne"),
        0x2F => Some("i16x8.lt_s"),
        0x30 => Some("i16x8.lt_u"),
        0x31 => Some("i16x8.gt_s"),
        0x32 => Some("i16x8.gt_u"),
        0x33 => Some("i16x8.le_s"),
        0x34 => Some("i16x8.le_u"),
        0x35 => Some("i16x8.ge_s"),
        0x36 => Some("i16x8.ge_u"),
        0x37 => Some("i32x4.eq"),
        0x38 => Some("i32x4.ne"),
        0x39 => Some("i32x4.lt_s"),
        0x3A => Some("i32x4.lt_u"),
        0x3B => Some("i32x4.gt_s"),
        0x3C => Some("i32x4.gt_u"),
        0x3D => Some("i32x4.le_s"),
        0x3E => Some("i32x4.le_u"),
        0x3F => Some("i32x4.ge_s"),
        0x40 => Some("i32x4.ge_u"),
        0x41 => Some("f32x4.eq"),
        0x42 => Some("f32x4.ne"),
        0x43 => Some("f32x4.lt"),
        0x44 => Some("f32x4.gt"),
        0x45 => Some("f32x4.le"),
        0x46 => Some("f32x4.ge"),
        0x47 => Some("f64x2.eq"),
        0x48 => Some("f64x2.ne"),
        0x49 => Some("f64x2.lt"),
        0x4A => Some("f64x2.gt"),
        0x4B => Some("f64x2.le"),
        0x4C => Some("f64x2.ge"),
        0x4D => Some("v128.not"),
        0x4E => Some("v128.and"),
        0x4F => Some("v128.andnot"),
        0x50 => Some("v128.or"),
        0x51 => Some("v128.xor"),
        0x52 => Some("v128.bitselect"),
        0x53 => Some("v128.any_true"),
        0x54..=0x5B => {
            let memarg = cur.read_memarg()?;
            let lane = cur.read_u8()?;
            *operands = format!("{memarg}, lane={lane}");
            Some(match sub {
                0x54 => "v128.load8_lane",
                0x55 => "v128.load16_lane",
                0x56 => "v128.load32_lane",
                0x57 => "v128.load64_lane",
                0x58 => "v128.store8_lane",
                0x59 => "v128.store16_lane",
                0x5A => "v128.store32_lane",
                _ => "v128.store64_lane",
            })
        }
        0x5C => {
            *operands = cur.read_memarg()?;
            Some("v128.load32_zero")
        }
        0x5D => {
            *operands = cur.read_memarg()?;
            Some("v128.load64_zero")
        }
        0x5E => Some("f32x4.demote_f64x2_zero"),
        0x5F => Some("f64x2.promote_low_f32x4"),
        0x60 => Some("i8x16.abs"),
        0x61 => Some("i8x16.neg"),
        0x62 => Some("i8x16.popcnt"),
        0x63 => Some("i8x16.all_true"),
        0x64 => Some("i8x16.bitmask"),
        0x65 => Some("i8x16.narrow_i16x8_s"),
        0x66 => Some("i8x16.narrow_i16x8_u"),
        0x67 => Some("f32x4.ceil"),
        0x68 => Some("f32x4.floor"),
        0x69 => Some("f32x4.trunc"),
        0x6A => Some("f32x4.nearest"),
        0x6B => Some("i8x16.shl"),
        0x6C => Some("i8x16.shr_s"),
        0x6D => Some("i8x16.shr_u"),
        0x6E => Some("i8x16.add"),
        0x6F => Some("i8x16.add_sat_s"),
        0x70 => Some("i8x16.add_sat_u"),
        0x71 => Some("i8x16.sub"),
        0x72 => Some("i8x16.sub_sat_s"),
        0x73 => Some("i8x16.sub_sat_u"),
        0x74 => Some("f64x2.ceil"),
        0x75 => Some("f64x2.floor"),
        0x76 => Some("i8x16.min_s"),
        0x77 => Some("i8x16.min_u"),
        0x78 => Some("i8x16.max_s"),
        0x79 => Some("i8x16.max_u"),
        0x7A => Some("f64x2.trunc"),
        0x7B => Some("i8x16.avgr_u"),
        0x7C => Some("i16x8.extadd_pairwise_i8x16_s"),
        0x7D => Some("i16x8.extadd_pairwise_i8x16_u"),
        0x7E => Some("i32x4.extadd_pairwise_i16x8_s"),
        0x7F => Some("i32x4.extadd_pairwise_i16x8_u"),
        0x80 => Some("i16x8.abs"),
        0x81 => Some("i16x8.neg"),
        0x82 => Some("i16x8.q15mulr_sat_s"),
        0x83 => Some("i16x8.all_true"),
        0x84 => Some("i16x8.bitmask"),
        0x85 => Some("i16x8.narrow_i32x4_s"),
        0x86 => Some("i16x8.narrow_i32x4_u"),
        0x87 => Some("i16x8.extend_low_i8x16_s"),
        0x88 => Some("i16x8.extend_high_i8x16_s"),
        0x89 => Some("i16x8.extend_low_i8x16_u"),
        0x8A => Some("i16x8.extend_high_i8x16_u"),
        0x8B => Some("i16x8.shl"),
        0x8C => Some("i16x8.shr_s"),
        0x8D => Some("i16x8.shr_u"),
        0x8E => Some("i16x8.add"),
        0x8F => Some("i16x8.add_sat_s"),
        0x90 => Some("i16x8.add_sat_u"),
        0x91 => Some("i16x8.sub"),
        0x92 => Some("i16x8.sub_sat_s"),
        0x93 => Some("i16x8.sub_sat_u"),
        0x94 => Some("f64x2.nearest"),
        0x95 => Some("i16x8.mul"),
        0x96 => Some("i16x8.min_s"),
        0x97 => Some("i16x8.min_u"),
        0x98 => Some("i16x8.max_s"),
        0x99 => Some("i16x8.max_u"),
        0x9B => Some("i16x8.avgr_u"),
        0x9C => Some("i16x8.extmul_low_i8x16_s"),
        0x9D => Some("i16x8.extmul_high_i8x16_s"),
        0x9E => Some("i16x8.extmul_low_i8x16_u"),
        0x9F => Some("i16x8.extmul_high_i8x16_u"),
        0xA0 => Some("i32x4.abs"),
        0xA1 => Some("i32x4.neg"),
        0xA3 => Some("i32x4.all_true"),
        0xA4 => Some("i32x4.bitmask"),
        0xA7 => Some("i32x4.extend_low_i16x8_s"),
        0xA8 => Some("i32x4.extend_high_i16x8_s"),
        0xA9 => Some("i32x4.extend_low_i16x8_u"),
        0xAA => Some("i32x4.extend_high_i16x8_u"),
        0xAB => Some("i32x4.shl"),
        0xAC => Some("i32x4.shr_s"),
        0xAD => Some("i32x4.shr_u"),
        0xAE => Some("i32x4.add"),
        0xB1 => Some("i32x4.sub"),
        0xB5 => Some("i32x4.mul"),
        0xB6 => Some("i32x4.min_s"),
        0xB7 => Some("i32x4.min_u"),
        0xB8 => Some("i32x4.max_s"),
        0xB9 => Some("i32x4.max_u"),
        0xBA => Some("i32x4.dot_i16x8_s"),
        0xBC => Some("i32x4.extmul_low_i16x8_s"),
        0xBD => Some("i32x4.extmul_high_i16x8_s"),
        0xBE => Some("i32x4.extmul_low_i16x8_u"),
        0xBF => Some("i32x4.extmul_high_i16x8_u"),
        0xC0 => Some("i64x2.abs"),
        0xC1 => Some("i64x2.neg"),
        0xC3 => Some("i64x2.all_true"),
        0xC4 => Some("i64x2.bitmask"),
        0xC7 => Some("i64x2.extend_low_i32x4_s"),
        0xC8 => Some("i64x2.extend_high_i32x4_s"),
        0xC9 => Some("i64x2.extend_low_i32x4_u"),
        0xCA => Some("i64x2.extend_high_i32x4_u"),
        0xCB => Some("i64x2.shl"),
        0xCC => Some("i64x2.shr_s"),
        0xCD => Some("i64x2.shr_u"),
        0xCE => Some("i64x2.add"),
        0xD1 => Some("i64x2.sub"),
        0xD5 => Some("i64x2.mul"),
        0xD6 => Some("i64x2.eq"),
        0xD7 => Some("i64x2.ne"),
        0xD8 => Some("i64x2.lt_s"),
        0xD9 => Some("i64x2.gt_s"),
        0xDA => Some("i64x2.le_s"),
        0xDB => Some("i64x2.ge_s"),
        0xDC => Some("i64x2.extmul_low_i32x4_s"),
        0xDD => Some("i64x2.extmul_high_i32x4_s"),
        0xDE => Some("i64x2.extmul_low_i32x4_u"),
        0xDF => Some("i64x2.extmul_high_i32x4_u"),
        0xE0 => Some("f32x4.abs"),
        0xE1 => Some("f32x4.neg"),
        0xE3 => Some("f32x4.sqrt"),
        0xE4 => Some("f32x4.add"),
        0xE5 => Some("f32x4.sub"),
        0xE6 => Some("f32x4.mul"),
        0xE7 => Some("f32x4.div"),
        0xE8 => Some("f32x4.min"),
        0xE9 => Some("f32x4.max"),
        0xEA => Some("f32x4.pmin"),
        0xEB => Some("f32x4.pmax"),
        0xEC => Some("f64x2.abs"),
        0xED => Some("f64x2.neg"),
        0xEF => Some("f64x2.sqrt"),
        0xF0 => Some("f64x2.add"),
        0xF1 => Some("f64x2.sub"),
        0xF2 => Some("f64x2.mul"),
        0xF3 => Some("f64x2.div"),
        0xF4 => Some("f64x2.min"),
        0xF5 => Some("f64x2.max"),
        0xF6 => Some("f64x2.pmin"),
        0xF7 => Some("f64x2.pmax"),
        0xF8 => Some("i32x4.trunc_sat_f32x4_s"),
        0xF9 => Some("i32x4.trunc_sat_f32x4_u"),
        0xFA => Some("f32x4.convert_i32x4_s"),
        0xFB => Some("f32x4.convert_i32x4_u"),
        0xFC => Some("i32x4.trunc_sat_f64x2_s_zero"),
        0xFD => Some("i32x4.trunc_sat_f64x2_u_zero"),
        0xFE => Some("f64x2.convert_low_i32x4_s"),
        0xFF => Some("f64x2.convert_low_i32x4_u"),
        _ => None,
    }
}

pub fn decode_one(bytes: &[u8], address: u64) -> Option<Instruction> {
    let mut cur = ByteCursor::new(bytes);
    let opcode = cur.read_u8()?;
    let mut flow = Flow::Linear;
    let mut operands = String::new();

    let mnemonic: String = match opcode {
        0x00 => {
            flow = Flow::Return;
            "unreachable".into()
        }
        0x01 => "nop".into(),
        0x02 => {
            operands = cur.read_blocktype()?;
            "block".into()
        }
        0x03 => {
            operands = cur.read_blocktype()?;
            "loop".into()
        }
        0x04 => {
            operands = cur.read_blocktype()?;
            "if".into()
        }
        0x05 => "else".into(),
        0x08 => {
            flow = Flow::Return;
            operands = cur.read_leb_u32()?.to_string();
            "throw".into()
        }
        0x0A => {
            flow = Flow::Return;
            "throw_ref".into()
        }
        0x0B => "end".into(),
        0x0C => {
            operands = cur.read_leb_u32()?.to_string();
            "br".into()
        }
        0x0D => {
            operands = cur.read_leb_u32()?.to_string();
            "br_if".into()
        }
        0x0E => {
            let count = cur.read_leb_u32()?.min(4096);
            let mut parts = Vec::with_capacity(count as usize);
            for _ in 0..count {
                parts.push(cur.read_leb_u32()?.to_string());
            }
            let def = cur.read_leb_u32()?;
            parts.push(format!("default={def}"));
            operands = parts.join(", ");
            "br_table".into()
        }
        0x0F => {
            flow = Flow::Return;
            "return".into()
        }
        0x10 => {
            flow = Flow::Call;
            operands = cur.read_leb_u32()?.to_string();
            "call".into()
        }
        0x11 => {
            flow = Flow::Call;
            let type_idx = cur.read_leb_u32()?;
            let table_idx = cur.read_leb_u32()?;
            operands = format!("type={type_idx}, table={table_idx}");
            "call_indirect".into()
        }
        0x12 => {
            flow = Flow::Return;
            operands = cur.read_leb_u32()?.to_string();
            "return_call".into()
        }
        0x13 => {
            flow = Flow::Return;
            let type_idx = cur.read_leb_u32()?;
            let table_idx = cur.read_leb_u32()?;
            operands = format!("type={type_idx}, table={table_idx}");
            "return_call_indirect".into()
        }
        0x1F => {
            let bt = cur.read_blocktype()?;
            let count = cur.read_leb_u32()?.min(256);
            for _ in 0..count {
                let kind = cur.read_u8()?;
                match kind {
                    0 | 1 => {
                        let _tag = cur.read_leb_u32()?;
                        let _lbl = cur.read_leb_u32()?;
                    }
                    2 | 3 => {
                        let _lbl = cur.read_leb_u32()?;
                    }
                    _ => return None,
                }
            }
            operands = bt;
            "try_table".into()
        }
        0x1A => "drop".into(),
        0x1B => "select".into(),
        0x1C => {
            let count = cur.read_leb_u32()?.min(64);
            for _ in 0..count {
                let _ = cur.read_u8()?;
            }
            "select".into()
        }
        0x20 => {
            operands = cur.read_leb_u32()?.to_string();
            "local.get".into()
        }
        0x21 => {
            operands = cur.read_leb_u32()?.to_string();
            "local.set".into()
        }
        0x22 => {
            operands = cur.read_leb_u32()?.to_string();
            "local.tee".into()
        }
        0x23 => {
            operands = cur.read_leb_u32()?.to_string();
            "global.get".into()
        }
        0x24 => {
            operands = cur.read_leb_u32()?.to_string();
            "global.set".into()
        }
        0x25 => {
            operands = cur.read_leb_u32()?.to_string();
            "table.get".into()
        }
        0x26 => {
            operands = cur.read_leb_u32()?.to_string();
            "table.set".into()
        }
        0x28..=0x3E => {
            operands = cur.read_memarg()?;
            match opcode {
                0x28 => "i32.load",
                0x29 => "i64.load",
                0x2A => "f32.load",
                0x2B => "f64.load",
                0x2C => "i32.load8_s",
                0x2D => "i32.load8_u",
                0x2E => "i32.load16_s",
                0x2F => "i32.load16_u",
                0x30 => "i64.load8_s",
                0x31 => "i64.load8_u",
                0x32 => "i64.load16_s",
                0x33 => "i64.load16_u",
                0x34 => "i64.load32_s",
                0x35 => "i64.load32_u",
                0x36 => "i32.store",
                0x37 => "i64.store",
                0x38 => "f32.store",
                0x39 => "f64.store",
                0x3A => "i32.store8",
                0x3B => "i32.store16",
                0x3C => "i64.store8",
                0x3D => "i64.store16",
                _ => "i64.store32",
            }
            .into()
        }
        0x3F => {
            let mem = cur.read_u8()?;
            operands = mem.to_string();
            "memory.size".into()
        }
        0x40 => {
            let mem = cur.read_u8()?;
            operands = mem.to_string();
            "memory.grow".into()
        }
        0x41 => {
            let imm = cur.read_leb_i32()?;
            operands = imm.to_string();
            "i32.const".into()
        }
        0x42 => {
            let imm = cur.read_leb_i64()?;
            operands = imm.to_string();
            "i64.const".into()
        }
        0x43 => {
            let raw = cur.read_bytes(4)?;
            let bits = u32::from_le_bytes(raw.try_into().ok()?);
            operands = format!("0x{bits:08x}");
            "f32.const".into()
        }
        0x44 => {
            let raw = cur.read_bytes(8)?;
            let bits = u64::from_le_bytes(raw.try_into().ok()?);
            operands = format!("0x{bits:016x}");
            "f64.const".into()
        }
        0x45 => "i32.eqz".into(),
        0x46 => "i32.eq".into(),
        0x47 => "i32.ne".into(),
        0x48 => "i32.lt_s".into(),
        0x49 => "i32.lt_u".into(),
        0x4A => "i32.gt_s".into(),
        0x4B => "i32.gt_u".into(),
        0x4C => "i32.le_s".into(),
        0x4D => "i32.le_u".into(),
        0x4E => "i32.ge_s".into(),
        0x4F => "i32.ge_u".into(),
        0x50 => "i64.eqz".into(),
        0x51 => "i64.eq".into(),
        0x52 => "i64.ne".into(),
        0x53 => "i64.lt_s".into(),
        0x54 => "i64.lt_u".into(),
        0x55 => "i64.gt_s".into(),
        0x56 => "i64.gt_u".into(),
        0x57 => "i64.le_s".into(),
        0x58 => "i64.le_u".into(),
        0x59 => "i64.ge_s".into(),
        0x5A => "i64.ge_u".into(),
        0x5B => "f32.eq".into(),
        0x5C => "f32.ne".into(),
        0x5D => "f32.lt".into(),
        0x5E => "f32.gt".into(),
        0x5F => "f32.le".into(),
        0x60 => "f32.ge".into(),
        0x61 => "f64.eq".into(),
        0x62 => "f64.ne".into(),
        0x63 => "f64.lt".into(),
        0x64 => "f64.gt".into(),
        0x65 => "f64.le".into(),
        0x66 => "f64.ge".into(),
        0x67 => "i32.clz".into(),
        0x68 => "i32.ctz".into(),
        0x69 => "i32.popcnt".into(),
        0x6A => "i32.add".into(),
        0x6B => "i32.sub".into(),
        0x6C => "i32.mul".into(),
        0x6D => "i32.div_s".into(),
        0x6E => "i32.div_u".into(),
        0x6F => "i32.rem_s".into(),
        0x70 => "i32.rem_u".into(),
        0x71 => "i32.and".into(),
        0x72 => "i32.or".into(),
        0x73 => "i32.xor".into(),
        0x74 => "i32.shl".into(),
        0x75 => "i32.shr_s".into(),
        0x76 => "i32.shr_u".into(),
        0x77 => "i32.rotl".into(),
        0x78 => "i32.rotr".into(),
        0x79 => "i64.clz".into(),
        0x7A => "i64.ctz".into(),
        0x7B => "i64.popcnt".into(),
        0x7C => "i64.add".into(),
        0x7D => "i64.sub".into(),
        0x7E => "i64.mul".into(),
        0x7F => "i64.div_s".into(),
        0x80 => "i64.div_u".into(),
        0x81 => "i64.rem_s".into(),
        0x82 => "i64.rem_u".into(),
        0x83 => "i64.and".into(),
        0x84 => "i64.or".into(),
        0x85 => "i64.xor".into(),
        0x86 => "i64.shl".into(),
        0x87 => "i64.shr_s".into(),
        0x88 => "i64.shr_u".into(),
        0x89 => "i64.rotl".into(),
        0x8A => "i64.rotr".into(),
        0x8B => "f32.abs".into(),
        0x8C => "f32.neg".into(),
        0x8D => "f32.ceil".into(),
        0x8E => "f32.floor".into(),
        0x8F => "f32.trunc".into(),
        0x90 => "f32.nearest".into(),
        0x91 => "f32.sqrt".into(),
        0x92 => "f32.add".into(),
        0x93 => "f32.sub".into(),
        0x94 => "f32.mul".into(),
        0x95 => "f32.div".into(),
        0x96 => "f32.min".into(),
        0x97 => "f32.max".into(),
        0x98 => "f32.copysign".into(),
        0x99 => "f64.abs".into(),
        0x9A => "f64.neg".into(),
        0x9B => "f64.ceil".into(),
        0x9C => "f64.floor".into(),
        0x9D => "f64.trunc".into(),
        0x9E => "f64.nearest".into(),
        0x9F => "f64.sqrt".into(),
        0xA0 => "f64.add".into(),
        0xA1 => "f64.sub".into(),
        0xA2 => "f64.mul".into(),
        0xA3 => "f64.div".into(),
        0xA4 => "f64.min".into(),
        0xA5 => "f64.max".into(),
        0xA6 => "f64.copysign".into(),
        0xA7 => "i32.wrap_i64".into(),
        0xA8 => "i32.trunc_f32_s".into(),
        0xA9 => "i32.trunc_f32_u".into(),
        0xAA => "i32.trunc_f64_s".into(),
        0xAB => "i32.trunc_f64_u".into(),
        0xAC => "i64.extend_i32_s".into(),
        0xAD => "i64.extend_i32_u".into(),
        0xAE => "i64.trunc_f32_s".into(),
        0xAF => "i64.trunc_f32_u".into(),
        0xB0 => "i64.trunc_f64_s".into(),
        0xB1 => "i64.trunc_f64_u".into(),
        0xB2 => "f32.convert_i32_s".into(),
        0xB3 => "f32.convert_i32_u".into(),
        0xB4 => "f32.convert_i64_s".into(),
        0xB5 => "f32.convert_i64_u".into(),
        0xB6 => "f32.demote_f64".into(),
        0xB7 => "f64.convert_i32_s".into(),
        0xB8 => "f64.convert_i32_u".into(),
        0xB9 => "f64.convert_i64_s".into(),
        0xBA => "f64.convert_i64_u".into(),
        0xBB => "f64.promote_f32".into(),
        0xBC => "i32.reinterpret_f32".into(),
        0xBD => "i64.reinterpret_f64".into(),
        0xBE => "f32.reinterpret_i32".into(),
        0xBF => "f64.reinterpret_i64".into(),
        0xC0 => "i32.extend8_s".into(),
        0xC1 => "i32.extend16_s".into(),
        0xC2 => "i64.extend8_s".into(),
        0xC3 => "i64.extend16_s".into(),
        0xC4 => "i64.extend32_s".into(),
        0xD0 => {
            let reftype = cur.read_u8()?;
            operands = format!("0x{reftype:02x}");
            "ref.null".into()
        }
        0xD1 => "ref.is_null".into(),
        0xD2 => {
            operands = cur.read_leb_u32()?.to_string();
            "ref.func".into()
        }
        0xFC => {
            let sub = cur.read_leb_u32()?;
            match sub {
                0 => "i32.trunc_sat_f32_s".into(),
                1 => "i32.trunc_sat_f32_u".into(),
                2 => "i32.trunc_sat_f64_s".into(),
                3 => "i32.trunc_sat_f64_u".into(),
                4 => "i64.trunc_sat_f32_s".into(),
                5 => "i64.trunc_sat_f32_u".into(),
                6 => "i64.trunc_sat_f64_s".into(),
                7 => "i64.trunc_sat_f64_u".into(),
                8 => {
                    let seg = cur.read_leb_u32()?;
                    let mem = cur.read_u8()?;
                    operands = format!("seg={seg}, mem={mem}");
                    "memory.init".into()
                }
                9 => {
                    operands = cur.read_leb_u32()?.to_string();
                    "data.drop".into()
                }
                10 => {
                    let dst_mem = cur.read_u8()?;
                    let src_mem = cur.read_u8()?;
                    operands = format!("dst={dst_mem}, src={src_mem}");
                    "memory.copy".into()
                }
                11 => {
                    let mem = cur.read_u8()?;
                    operands = format!("mem={mem}");
                    "memory.fill".into()
                }
                12 => {
                    let seg = cur.read_leb_u32()?;
                    let tbl = cur.read_leb_u32()?;
                    operands = format!("seg={seg}, tbl={tbl}");
                    "table.init".into()
                }
                13 => {
                    operands = cur.read_leb_u32()?.to_string();
                    "elem.drop".into()
                }
                14 => {
                    let dst = cur.read_leb_u32()?;
                    let src = cur.read_leb_u32()?;
                    operands = format!("dst={dst}, src={src}");
                    "table.copy".into()
                }
                15 => {
                    operands = cur.read_leb_u32()?.to_string();
                    "table.grow".into()
                }
                16 => {
                    operands = cur.read_leb_u32()?.to_string();
                    "table.size".into()
                }
                17 => {
                    operands = cur.read_leb_u32()?.to_string();
                    "table.fill".into()
                }
                _ => return None,
            }
        }
        0xFD => {
            let sub = cur.read_leb_u32()?;
            decode_simd_128(sub, &mut cur, &mut operands)?.into()
        }
        _ => return None,
    };

    let size = u8::try_from(cur.pos).ok().filter(|&s| s > 0)?;
    Some(Instruction {
        address,
        size,
        mnemonic,
        operands,
        flow,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    })
}
