#![forbid(unsafe_code)]
//! Lock-free `ZEUSPRB1` shared-memory ring buffer wire codec.

use serde::{Deserialize, Serialize};

/// Lock-free shared-memory ring buffer magic: `"ZEUSPRB1"`.
pub const PROBE_RING_MAGIC: u64 = 0x5A45_5553_5052_4231;
pub const PROBE_RING_VERSION: u32 = 1;
pub const PROBE_RING_HEADER_BYTES: usize = 64;
const RECORD_FIXED_BYTES: usize = 136;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u8)]
pub enum ProbeEventKind {
    Enter = 1,
    Leave = 2,
    IndirectCall = 3,
    Syscall = 4,
    HeapAlloc = 5,
    DecryptedBuffer = 6,
    MemWrite = 7,
    BasicBlock = 8,
}

impl ProbeEventKind {
    pub fn from_u8(v: u8) -> Result<Self, String> {
        match v {
            1 => Ok(Self::Enter),
            2 => Ok(Self::Leave),
            3 => Ok(Self::IndirectCall),
            4 => Ok(Self::Syscall),
            5 => Ok(Self::HeapAlloc),
            6 => Ok(Self::DecryptedBuffer),
            7 => Ok(Self::MemWrite),
            8 => Ok(Self::BasicBlock),
            other => Err(format!("Unknown probe event kind {other}")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeEventRecord {
    pub event_kind: ProbeEventKind,
    pub seq: u64,
    pub timestamp_ns: u64,
    pub tid: u64,
    pub hook_id: u32,
    pub pc: u64,
    pub ret_addr: u64,
    pub indirect_target: u64,
    pub ret_val: u64,
    pub args: [u64; 8],
    pub payload: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ProbeRingSnapshot {
    pub capacity: u64,
    pub write_head: u64,
    pub read_tail: u64,
    pub dropped: u64,
    pub events: Vec<ProbeEventRecord>,
}

/// Encode [`ProbeEventRecord`] items into a `ZEUSPRB1` shared-memory ring buffer snapshot.
pub fn encode_probe_ring(events: &[ProbeEventRecord], min_capacity: usize) -> Vec<u8> {
    let mut records_buf = Vec::new();
    for ev in events {
        let payload_len = ev.payload.len().min(4096);
        let aligned_payload = (payload_len + 7) & !7;
        let total_len = RECORD_FIXED_BYTES + aligned_payload;
        records_buf.extend_from_slice(&(total_len as u32).to_le_bytes());
        records_buf.push(ev.event_kind as u8);
        records_buf.extend_from_slice(&[0u8; 3]);
        records_buf.extend_from_slice(&ev.seq.to_le_bytes());
        records_buf.extend_from_slice(&ev.timestamp_ns.to_le_bytes());
        records_buf.extend_from_slice(&ev.tid.to_le_bytes());
        records_buf.extend_from_slice(&ev.hook_id.to_le_bytes());
        records_buf.extend_from_slice(&(payload_len as u32).to_le_bytes());
        records_buf.extend_from_slice(&ev.pc.to_le_bytes());
        records_buf.extend_from_slice(&ev.ret_addr.to_le_bytes());
        records_buf.extend_from_slice(&ev.indirect_target.to_le_bytes());
        records_buf.extend_from_slice(&ev.ret_val.to_le_bytes());
        for a in ev.args {
            records_buf.extend_from_slice(&a.to_le_bytes());
        }
        records_buf.extend_from_slice(&ev.payload[..payload_len]);
        records_buf.resize(records_buf.len() + (aligned_payload - payload_len), 0);
    }

    let capacity = min_capacity.max(records_buf.len()).max(4096);
    let mut out = vec![0u8; PROBE_RING_HEADER_BYTES + capacity];
    out[0..8].copy_from_slice(&PROBE_RING_MAGIC.to_le_bytes());
    out[8..12].copy_from_slice(&PROBE_RING_VERSION.to_le_bytes());
    out[16..24].copy_from_slice(&(capacity as u64).to_le_bytes());
    out[24..32].copy_from_slice(&(records_buf.len() as u64).to_le_bytes());
    out[32..40].copy_from_slice(&0u64.to_le_bytes());
    out[PROBE_RING_HEADER_BYTES..PROBE_RING_HEADER_BYTES + records_buf.len()]
        .copy_from_slice(&records_buf);
    out
}

/// Decode a `ZEUSPRB1` shared-memory ring buffer snapshot with strict bounds & magic checks.
pub fn decode_probe_ring(bytes: &[u8]) -> Result<ProbeRingSnapshot, String> {
    if bytes.len() < PROBE_RING_HEADER_BYTES {
        return Err("Probe ring buffer shorter than 64-byte ZEUSPRB1 header.".into());
    }
    let magic = u64::from_le_bytes(bytes[0..8].try_into().unwrap());
    if magic != PROBE_RING_MAGIC {
        return Err(format!("Invalid probe ring magic 0x{magic:016X}"));
    }
    let version = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    if version != PROBE_RING_VERSION {
        return Err(format!("Unsupported probe ring version {version}"));
    }
    let capacity = u64::from_le_bytes(bytes[16..24].try_into().unwrap());
    let write_head = u64::from_le_bytes(bytes[24..32].try_into().unwrap());
    let read_tail = u64::from_le_bytes(bytes[32..40].try_into().unwrap());
    let dropped = u64::from_le_bytes(bytes[40..48].try_into().unwrap());

    if capacity == 0 || PROBE_RING_HEADER_BYTES + capacity as usize > bytes.len() {
        return Err("Probe ring capacity exceeds buffer length.".into());
    }
    if read_tail > write_head {
        return Err("Probe ring read_tail exceeds write_head.".into());
    }
    let ring = &bytes[PROBE_RING_HEADER_BYTES..PROBE_RING_HEADER_BYTES + capacity as usize];
    let mut events = Vec::new();
    let mut cursor = read_tail;
    let cap_u64 = capacity;

    let read_ring_slice = |offset: u64, len: usize| -> Vec<u8> {
        let mut tmp = Vec::with_capacity(len);
        for i in 0..len {
            let idx = ((offset + i as u64) % cap_u64) as usize;
            tmp.push(ring[idx]);
        }
        tmp
    };

    while cursor < write_head {
        let rem = (write_head - cursor) as usize;
        if rem < RECORD_FIXED_BYTES {
            break;
        }
        let hdr = read_ring_slice(cursor, RECORD_FIXED_BYTES);
        let total_len = u32::from_le_bytes(hdr[0..4].try_into().unwrap()) as usize;
        if total_len < RECORD_FIXED_BYTES || total_len > rem || total_len > 16_384 {
            return Err(format!("Invalid probe record length {total_len}"));
        }
        let kind = ProbeEventKind::from_u8(hdr[4])?;
        let seq = u64::from_le_bytes(hdr[8..16].try_into().unwrap());
        let timestamp_ns = u64::from_le_bytes(hdr[16..24].try_into().unwrap());
        let tid = u64::from_le_bytes(hdr[24..32].try_into().unwrap());
        let hook_id = u32::from_le_bytes(hdr[32..36].try_into().unwrap());
        let payload_len = (u32::from_le_bytes(hdr[36..40].try_into().unwrap()) as usize)
            .min(total_len - RECORD_FIXED_BYTES);
        let pc = u64::from_le_bytes(hdr[40..48].try_into().unwrap());
        let ret_addr = u64::from_le_bytes(hdr[48..56].try_into().unwrap());
        let indirect_target = u64::from_le_bytes(hdr[56..64].try_into().unwrap());
        let ret_val = u64::from_le_bytes(hdr[64..72].try_into().unwrap());
        let mut args = [0u64; 8];
        for (i, slot) in args.iter_mut().enumerate() {
            let off = 72 + i * 8;
            *slot = u64::from_le_bytes(hdr[off..off + 8].try_into().unwrap());
        }
        let payload = if payload_len > 0 {
            read_ring_slice(cursor + RECORD_FIXED_BYTES as u64, payload_len)
        } else {
            Vec::new()
        };
        events.push(ProbeEventRecord {
            event_kind: kind,
            seq,
            timestamp_ns,
            tid,
            hook_id,
            pc,
            ret_addr,
            indirect_target,
            ret_val,
            args,
            payload,
        });
        cursor += total_len as u64;
    }

    Ok(ProbeRingSnapshot {
        capacity,
        write_head,
        read_tail,
        dropped,
        events,
    })
}
