use super::{EdgeKind, Flow, IndexedBlock, Instruction};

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
    let flags =
        flow | (u8::from(row.target.is_some()) << 3) | (u8::from(row.data_target.is_some()) << 4);
    let mut data = Vec::with_capacity(19 + row.mnemonic.len() + row.operands.len());
    data.extend([row.size, flags, mnemonic_length]);
    if let Some(target) = row.target {
        data.extend(target.to_le_bytes());
    }
    if let Some(target) = row.data_target {
        data.extend(target.to_le_bytes());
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
    if size == 0 || flags & 0xe0 != 0 {
        return Err(invalid_code());
    }
    let target = (flags & 8 != 0).then(|| take_word(&mut data)).transpose()?;
    let data_target = (flags & 16 != 0)
        .then(|| take_word(&mut data))
        .transpose()?;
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
