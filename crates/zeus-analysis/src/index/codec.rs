use super::{EdgeKind, Flow, IndexedBlock, IndexedFunction, IndexedString, Instruction};
use crate::demand::BodyCoverage;
use zeus_arch::SleighPayload;
use zeus_core::arch::Endian;
use zeus_core::db::bin_codec::{BinReader, BinWriter};

const FN_MAGIC: [u8; 4] = *b"ZFN\0";
const STR_MAGIC: [u8; 4] = *b"ZST\0";
const VAL_MAGIC: [u8; 4] = *b"ZTY\0";
const BODY_MAGIC: [u8; 4] = *b"ZBDY";

fn invalid_code() -> String {
    "Invalid code record in the project index.".into()
}

pub(super) fn pack_instruction(row: &Instruction) -> Result<Vec<u8>, String> {
    let mnemonic_length = u8::try_from(row.mnemonic.len()).map_err(|_| invalid_code())?;
    let flow = match row.flow {
        Flow::Linear => 0,
        Flow::Call => 1,
        Flow::Conditional => 2,
        Flow::Jump => 3,
        Flow::Return => 4,
    };
    let flags = flow
        | (u8::from(row.target.is_some()) << 3)
        | (u8::from(row.data_target.is_some()) << 4)
        | (u8::from(row.sleigh.is_some()) << 5)
        | (u8::from(row.delay_slots != 0) << 6)
        | (u8::from(row.packet_flags != 0) << 7);
    let mut data = Vec::with_capacity(29 + row.mnemonic.len() + row.operands.len());
    data.extend([row.size, flags, mnemonic_length]);
    if row.packet_flags != 0 {
        data.push(row.packet_flags);
    }
    if let Some(target) = row.target {
        data.extend(target.to_le_bytes());
    }
    if let Some(target) = row.data_target {
        data.extend(target.to_le_bytes());
    }
    if let Some(sleigh) = row.sleigh.as_ref() {
        let sleigh_bytes = sleigh.as_bytes();
        let bytes_len = u8::try_from(sleigh_bytes.len()).map_err(|_| invalid_code())?;
        data.push(match sleigh.endian {
            Endian::Little => 0,
            Endian::Big => 1,
        });
        data.extend(sleigh.context.to_le_bytes());
        data.push(sleigh.delay_slots);
        data.push(bytes_len);
        data.extend(sleigh_bytes);
    }
    data.extend(row.mnemonic.as_bytes());
    data.extend(row.operands.as_bytes());
    Ok(data)
}

fn take_word(data: &mut &[u8]) -> Result<u64, String> {
    let (word, rest) = data.split_first_chunk::<8>().ok_or_else(invalid_code)?;
    *data = rest;
    Ok(u64::from_le_bytes(*word))
}

pub fn read_instruction(address: u64, data: &[u8]) -> Result<Instruction, String> {
    let (&[size, flags, mnemonic_length], mut data) =
        data.split_first_chunk::<3>().ok_or_else(invalid_code)?;
    let flow = match flags & 7 {
        0 => Flow::Linear,
        1 => Flow::Call,
        2 => Flow::Conditional,
        3 => Flow::Jump,
        4 => Flow::Return,
        _ => return Err(invalid_code()),
    };
    if size == 0 {
        return Err(invalid_code());
    }
    let packet_flags = if flags & 0x80 != 0 {
        let (&[pf], rest) = data.split_first_chunk::<1>().ok_or_else(invalid_code)?;
        data = rest;
        pf
    } else {
        0
    };
    let target = (flags & 8 != 0).then(|| take_word(&mut data)).transpose()?;
    let data_target = (flags & 16 != 0)
        .then(|| take_word(&mut data))
        .transpose()?;
    let sleigh = if flags & 32 != 0 {
        let (&[endian_b, c0, c1, c2, c3, delay_slots, bytes_len], rest) =
            data.split_first_chunk::<7>().ok_or_else(invalid_code)?;
        let endian = match endian_b {
            0 => Endian::Little,
            1 => Endian::Big,
            _ => return Err(invalid_code()),
        };
        let context = u32::from_le_bytes([c0, c1, c2, c3]);
        let (raw_bytes, tail) = rest
            .split_at_checked(usize::from(bytes_len))
            .ok_or_else(invalid_code)?;
        if raw_bytes.len() > 16 {
            return Err(invalid_code());
        }
        data = tail;
        Some(SleighPayload::from_slice(
            endian,
            context,
            delay_slots,
            raw_bytes,
        ))
    } else {
        None
    };
    let (data, structured) = match data.iter().position(|&b| b == 0xFF) {
        Some(pos) => {
            let structured = serde_json::from_slice(&data[pos + 1..]).ok();
            (&data[..pos], structured)
        }
        None => (data, None),
    };
    let (mnemonic, operands) = data
        .split_at_checked(usize::from(mnemonic_length))
        .ok_or_else(invalid_code)?;
    let string = |data| {
        std::str::from_utf8(data)
            .map(str::to_owned)
            .map_err(|_| invalid_code())
    };
    Ok(Instruction {
        address,
        size,
        mnemonic: string(mnemonic)?,
        operands: string(operands)?,
        flow,
        target,
        data_target,
        delay_slots: u8::from((flags & 0x40) != 0),
        packet_flags,
        sleigh,
        structured,
    })
}

pub(super) fn pack_block(block: &IndexedBlock) -> Result<Vec<u8>, String> {
    let mut data = Vec::with_capacity(20 + block.successors.len() * 9);
    data.extend(block.start.to_le_bytes());
    data.extend(block.last.to_le_bytes());
    data.extend(
        u32::try_from(block.instructions)
            .map_err(|_| invalid_code())?
            .to_le_bytes(),
    );
    for &(address, kind) in &block.successors {
        data.extend(address.to_le_bytes());
        data.push(match kind {
            EdgeKind::Taken => 0,
            EdgeKind::Fallthrough => 1,
            EdgeKind::Jump => 2,
        });
    }
    Ok(data)
}

pub fn read_block(mut data: &[u8]) -> Result<IndexedBlock, String> {
    let start = take_word(&mut data)?;
    let last = take_word(&mut data)?;
    let (count, mut rest) = data.split_first_chunk::<4>().ok_or_else(invalid_code)?;
    let instructions = u32::from_le_bytes(*count) as usize;
    let mut successors = Vec::new();
    while !rest.is_empty() {
        let address = take_word(&mut rest)?;
        let (kind, tail) = rest.split_first().ok_or_else(invalid_code)?;
        let edge = match kind {
            0 => EdgeKind::Taken,
            1 => EdgeKind::Fallthrough,
            2 => EdgeKind::Jump,
            _ => return Err(invalid_code()),
        };
        successors.push((address, edge));
        rest = tail;
    }
    Ok(IndexedBlock {
        start,
        last,
        instructions,
        successors,
    })
}

pub(super) fn pack_function(row: &IndexedFunction) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(48 + row.name.len() + row.source.len());
    w.write_magic(FN_MAGIC, 1);
    w.write_u64(row.start);
    w.write_u64(row.end);
    w.write_u64(row.limit);
    w.write_str(&row.name);
    w.write_str(&row.source);
    w.write_u64(row.coverage.end);
    w.write_bool(row.coverage.capped);
    w.write_varu64(row.coverage.budget as u64);
    w.into_vec()
}

pub(crate) fn read_function(encoded: &[u8]) -> Result<IndexedFunction, String> {
    if encoded.starts_with(&FN_MAGIC) {
        let mut r = BinReader::new(encoded);
        let ver = r.read_magic(FN_MAGIC)?;
        if ver != 1 {
            return Err(format!("Unsupported indexed function version {ver}."));
        }
        let start = r.read_u64()?;
        let end = r.read_u64()?;
        let limit = r.read_u64()?;
        let name = r.read_str()?.to_owned();
        let source = r.read_str()?.to_owned();
        let cov_end = r.read_u64()?;
        let capped = r.read_bool()?;
        let budget = usize::try_from(r.read_varu64()?).map_err(|_| invalid_code())?;
        return Ok(IndexedFunction {
            start,
            end,
            limit,
            name,
            source,
            coverage: BodyCoverage {
                end: cov_end,
                capped,
                budget,
            },
        });
    }
    serde_json::from_slice(encoded)
        .map_err(|error| format!("Invalid project index function record. {error}"))
}

pub(super) fn pack_string(text: &str, length: usize, wide: bool) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(16 + text.len());
    w.write_magic(STR_MAGIC, 1);
    w.write_str(text);
    w.write_varu64(length as u64);
    w.write_bool(wide);
    w.into_vec()
}

pub(super) fn read_indexed_string(encoded: &[u8]) -> Result<IndexedString, String> {
    if encoded.starts_with(&STR_MAGIC) {
        let mut r = BinReader::new(encoded);
        let ver = r.read_magic(STR_MAGIC)?;
        if ver != 1 {
            return Err(format!("Unsupported indexed string version {ver}."));
        }
        let text = r.read_str()?.to_owned();
        let length = usize::try_from(r.read_varu64()?).map_err(|_| invalid_code())?;
        let wide = r.read_bool()?;
        return Ok(IndexedString { text, length, wide });
    }
    serde_json::from_slice(encoded)
        .map_err(|error| format!("Invalid project index string record. {error}"))
}

pub(super) fn pack_value(value: &serde_json::Value) -> Vec<u8> {
    let mut w = BinWriter::with_capacity(64);
    w.write_magic(VAL_MAGIC, 1);
    w.write_json_value(value);
    w.into_vec()
}

pub fn read_value(encoded: &[u8]) -> Result<serde_json::Value, String> {
    if encoded.starts_with(&VAL_MAGIC) {
        let mut r = BinReader::new(encoded);
        let ver = r.read_magic(VAL_MAGIC)?;
        if ver != 1 {
            return Err(format!("Unsupported indexed type version {ver}."));
        }
        return r.read_json_value();
    }
    serde_json::from_slice(encoded)
        .map_err(|error| format!("Invalid project index record. {error}"))
}

pub(crate) fn pack_body(rows: &[Instruction], coverage: BodyCoverage) -> Result<Vec<u8>, String> {
    let mut w = BinWriter::with_capacity(24 + rows.len() * 24);
    w.write_magic(BODY_MAGIC, 1);
    w.write_u64(coverage.end);
    w.write_bool(coverage.capped);
    w.write_varu64(coverage.budget as u64);
    w.write_varu64(rows.len() as u64);
    for row in rows {
        let packed = pack_instruction(row)?;
        w.write_u64(row.address);
        w.write_bytes(&packed);
    }
    Ok(w.into_vec())
}

pub(crate) fn read_body(encoded: &[u8]) -> Result<(Vec<Instruction>, BodyCoverage), String> {
    if encoded.starts_with(&BODY_MAGIC) {
        let mut r = BinReader::new(encoded);
        let ver = r.read_magic(BODY_MAGIC)?;
        if ver != 1 {
            return Err(format!("Unsupported body cache version {ver}."));
        }
        let cov_end = r.read_u64()?;
        let capped = r.read_bool()?;
        let budget = usize::try_from(r.read_varu64()?).map_err(|_| invalid_code())?;
        let count = usize::try_from(r.read_varu64()?).map_err(|_| invalid_code())?;
        let mut rows = Vec::with_capacity(count.min(65_536));
        for _ in 0..count {
            let addr = r.read_u64()?;
            let insn_bytes = r.read_bytes()?;
            rows.push(read_instruction(addr, insn_bytes)?);
        }
        return Ok((
            rows,
            BodyCoverage {
                end: cov_end,
                capped,
                budget,
            },
        ));
    }
    serde_json::from_slice(encoded).map_err(|error| format!("Invalid cached body. {error}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn instruction_codec_roundtrip_sleigh_and_legacy() {
        let legacy = Instruction {
            address: 0x1000,
            size: 4,
            mnemonic: "add".into(),
            operands: "x0, x1, #1".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let packed_legacy = pack_instruction(&legacy).expect("pack legacy");
        assert_eq!(packed_legacy[1] & 0x60, 0);
        let decoded_legacy = read_instruction(0x1000, &packed_legacy).expect("read legacy");
        assert_eq!(decoded_legacy.mnemonic, "add");
        assert_eq!(decoded_legacy.operands, "x0, x1, #1");
        assert_eq!(decoded_legacy.delay_slots, 0);
        assert!(decoded_legacy.sleigh.is_none());

        let mips_branch = Instruction {
            address: 0x1004,
            size: 4,
            mnemonic: "beq".into(),
            operands: "$t0, $zero, 0x1010".into(),
            flow: Flow::Conditional,
            target: Some(0x1010),
            data_target: None,
            delay_slots: 1,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let packed_mips = pack_instruction(&mips_branch).expect("pack mips delay slot");
        assert_ne!(packed_mips[1] & 0x40, 0);
        let decoded_mips = read_instruction(0x1004, &packed_mips).expect("read mips delay slot");
        assert_eq!(decoded_mips.delay_slots, 1);
        assert_eq!(decoded_mips.target, Some(0x1010));
        assert!(decoded_mips.sleigh.is_none());

        let with_sleigh = Instruction {
            address: 0x2000,
            size: 8,
            mnemonic: "jne".into(),
            operands: "r1, 0, -0x18".into(),
            flow: Flow::Conditional,
            target: Some(0x1ff0),
            data_target: Some(0x3000),
            delay_slots: 1,
            packet_flags: 0,
            sleigh: Some(SleighPayload::from_slice(
                Endian::Big,
                0xdead_beef,
                1,
                &[0x55, 0x01, 0xfd, 0xff, 0, 0, 0, 0],
            )),
            structured: None,
        };
        let packed_sleigh = pack_instruction(&with_sleigh).expect("pack sleigh");
        assert_ne!(packed_sleigh[1] & 0x20, 0);
        let decoded_sleigh = read_instruction(0x2000, &packed_sleigh).expect("read sleigh");
        assert_eq!(decoded_sleigh.flow, Flow::Conditional);
        assert_eq!(decoded_sleigh.target, Some(0x1ff0));
        assert_eq!(decoded_sleigh.data_target, Some(0x3000));
        let payload = decoded_sleigh.sleigh.expect("sleigh payload present");
        assert_eq!(payload.endian, Endian::Big);
        assert_eq!(payload.context, 0xdead_beef);
        assert_eq!(payload.delay_slots, 1);
        assert_eq!(payload.as_bytes(), &[0x55, 0x01, 0xfd, 0xff, 0, 0, 0, 0]);

        let with_wide_sleigh = Instruction {
            address: 0x2010,
            size: 12,
            mnemonic: "movaps".into(),
            operands: "xmm0, xmm1".into(),
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: Some(SleighPayload::from_slice(
                Endian::Little,
                0,
                0,
                &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12],
            )),
            structured: None,
        };
        let packed_wide = pack_instruction(&with_wide_sleigh).expect("pack 12B sleigh");
        let decoded_wide = read_instruction(0x2010, &packed_wide).expect("read 12B sleigh");
        assert_eq!(
            decoded_wide.sleigh.unwrap().as_bytes(),
            &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]
        );
    }
}
