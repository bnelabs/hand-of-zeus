#![forbid(unsafe_code)]

// BSDIFF40, whose control, difference and extra streams use bzip2.
use bzip2_rs::DecoderReader;
use std::io::{self, Read, Write};

pub(super) const MAX_OPERATION_BYTES: u64 = 24 * 1024 * 1024;

pub(super) fn apply(
    patch: &[u8],
    source: &[u8],
    output: &mut impl Write,
    size: u64,
) -> Result<(), String> {
    let header = patch.get(..32).ok_or("Truncated BSDIFF40 header.")?;
    if &header[..8] != b"BSDIFF40" {
        return Err("Unsupported SOURCE_BSDIFF encoding. Expected BSDIFF40.".into());
    }
    let stream_length = |start| {
        usize::try_from(decode(header[start..start + 8].try_into().unwrap()))
            .map_err(|_| "Invalid BSDIFF40 stream length.")
    };
    let difference = 32usize
        .checked_add(stream_length(8)?)
        .ok_or("BSDIFF40 control range overflow.")?;
    let extra = difference
        .checked_add(stream_length(16)?)
        .filter(|&end| end <= patch.len())
        .ok_or("Invalid BSDIFF40 stream ranges.")?;
    if u64::try_from(decode(header[24..].try_into().unwrap())).ok() != Some(size) {
        return Err("BSDIFF40 target size disagrees with the destination.".into());
    }

    let mut control = DecoderReader::new(&patch[32..difference]);
    let mut diff = DecoderReader::new(&patch[difference..extra]);
    let mut literal = DecoderReader::new(&patch[extra..]);
    let mut remaining = size;
    let mut old = 0_i64;
    let mut buffer = [0; 16 * 1024];
    // A seek-only triple is valid and can adjust the source position. Bound
    // malformed controls even when they do not consume any target bytes.
    for _ in 0..size.saturating_add(1_024) {
        if remaining == 0 {
            if eof(&mut control)? && eof(&mut diff)? && eof(&mut literal)? {
                return Ok(());
            }
            return Err("BSDIFF40 streams contain extra decoded data.".into());
        }
        let mut triple = [0; 24];
        control.read_exact(&mut triple).map_err(|e| e.to_string())?;
        let add = u64::try_from(decode(triple[..8].try_into().unwrap()))
            .map_err(|_| "Negative BSDIFF40 difference span.")?;
        let copy = u64::try_from(decode(triple[8..16].try_into().unwrap()))
            .map_err(|_| "Negative BSDIFF40 literal span.")?;
        let seek = decode(triple[16..].try_into().unwrap());
        let consumed = add
            .checked_add(copy)
            .filter(|n| *n <= remaining)
            .ok_or("BSDIFF40 spans exceed the destination.")?;
        let mut pending = add;
        while pending > 0 {
            let count = pending.min(buffer.len() as u64) as usize;
            diff.read_exact(&mut buffer[..count])
                .map_err(|e| e.to_string())?;
            for (index, byte) in buffer[..count].iter_mut().enumerate() {
                let offset = old
                    .checked_add(index as i64)
                    .ok_or("BSDIFF40 source offset overflow.")?;
                if let Some(value) = usize::try_from(offset).ok().and_then(|at| source.get(at)) {
                    *byte = byte.wrapping_add(*value);
                }
            }
            output
                .write_all(&buffer[..count])
                .map_err(|e| e.to_string())?;
            old = old
                .checked_add(count as i64)
                .ok_or("BSDIFF40 source offset overflow.")?;
            pending -= count as u64;
        }
        let observed =
            io::copy(&mut (&mut literal).take(copy), output).map_err(|e| e.to_string())?;
        if observed != copy {
            return Err("BSDIFF40 literal stream ended early.".into());
        }
        old = old
            .checked_add(seek)
            .ok_or("BSDIFF40 source offset overflow.")?;
        remaining -= consumed;
    }
    Err("BSDIFF40 control budget exceeded.".into())
}

fn eof(input: &mut impl Read) -> Result<bool, String> {
    input
        .read(&mut [0])
        .map(|size| size == 0)
        .map_err(|e| e.to_string())
}

fn decode(mut bytes: [u8; 8]) -> i64 {
    let negative = bytes[7] & 0x80 != 0;
    bytes[7] &= 0x7f;
    let magnitude = i64::from_le_bytes(bytes);
    if negative { -magnitude } else { magnitude }
}
