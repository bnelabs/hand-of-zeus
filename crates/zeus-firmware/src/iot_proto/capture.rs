#![forbid(unsafe_code)]

//! Streaming packet capture readers (`PCAP`, `PCAPNG`, `btsnoop_hci.log`) with
//! transparent `.gz` stream support and constant memory overhead (`< 20 MiB`).

use flate2::read::GzDecoder;
use std::fs::File;
use std::io::{BufReader, Read};
use std::path::Path;

pub const LINKTYPE_NULL: u32 = 0;
pub const LINKTYPE_ETHERNET: u32 = 1;
pub const LINKTYPE_RAW: u32 = 101;
pub const LINKTYPE_LOOP: u32 = 108;
pub const LINKTYPE_LINUX_SLL: u32 = 113;
pub const LINKTYPE_LAPB: u32 = 177;
pub const LINKTYPE_BLUETOOTH_HCI_H4: u32 = 187;
pub const LINKTYPE_IEEE802_15_4_WITHFCS: u32 = 195;
pub const LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR: u32 = 201;
pub const LINKTYPE_IEEE802_15_4_NONASK_PHY: u32 = 215;
pub const LINKTYPE_IPV4: u32 = 228;
pub const LINKTYPE_IPV6: u32 = 229;
pub const LINKTYPE_IEEE802_15_4_NOFCS: u32 = 230;
pub const LINKTYPE_BLUETOOTH_LE_LL: u32 = 251;
pub const LINKTYPE_BLUETOOTH_LINUX_MONITOR: u32 = 254;
pub const LINKTYPE_WIRESHARK_UPPER_PDU: u32 = 252;
pub const LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR: u32 = 256;
pub const LINKTYPE_LINUX_SLL2: u32 = 276;
pub const LINKTYPE_IEEE802_15_4_TAP: u32 = 283;

// Normalized synthetic link-types for btsnoop datalink variants
pub const LINKTYPE_BTSNOOP_H1: u32 = 0x1_03E9;
pub const LINKTYPE_BTSNOOP_H4: u32 = 0x1_03EA;
pub const LINKTYPE_BTSNOOP_BTMON: u32 = 0x1_07D1;

#[derive(Clone, Debug)]
pub struct RawPacket {
    pub index: usize,
    pub timestamp_us: u64,
    pub link_type: u32,
    pub orig_len: u32,
    pub flags: u32,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug)]
pub struct CaptureMeta {
    pub format: String,
    pub gzip_compressed: bool,
    pub link_types: Vec<u32>,
    pub packet_count: usize,
}

fn read_u16(b: &[u8], le: bool) -> u16 {
    let arr: [u8; 2] = [b[0], b[1]];
    if le {
        u16::from_le_bytes(arr)
    } else {
        u16::from_be_bytes(arr)
    }
}

fn read_u32(b: &[u8], le: bool) -> u32 {
    let arr: [u8; 4] = [b[0], b[1], b[2], b[3]];
    if le {
        u32::from_le_bytes(arr)
    } else {
        u32::from_be_bytes(arr)
    }
}

fn read_u64(b: &[u8], le: bool) -> u64 {
    let arr: [u8; 8] = [b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]];
    if le {
        u64::from_le_bytes(arr)
    } else {
        u64::from_be_bytes(arr)
    }
}

struct PrefixedReader<R: Read> {
    prefix: Vec<u8>,
    pos: usize,
    inner: R,
}

impl<R: Read> PrefixedReader<R> {
    fn new(prefix: Vec<u8>, inner: R) -> Self {
        Self {
            prefix,
            pos: 0,
            inner,
        }
    }
}

impl<R: Read> Read for PrefixedReader<R> {
    fn read(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        if self.pos < self.prefix.len() {
            let avail = &self.prefix[self.pos..];
            let n = avail.len().min(buf.len());
            buf[..n].copy_from_slice(&avail[..n]);
            self.pos += n;
            return Ok(n);
        }
        self.inner.read(buf)
    }
}

fn read_exact_or_eof<R: Read>(reader: &mut R, buf: &mut [u8]) -> Result<bool, String> {
    let mut off = 0usize;
    while off < buf.len() {
        match reader.read(&mut buf[off..]) {
            Ok(0) => {
                if off == 0 {
                    return Ok(false);
                }
                return Err(format!(
                    "Truncated capture record ({off}/{} bytes).",
                    buf.len()
                ));
            }
            Ok(n) => off += n,
            Err(e) => return Err(format!("Capture I/O error: {e}")),
        }
    }
    Ok(true)
}

fn skip_exact<R: Read>(reader: &mut R, mut remaining: usize) -> Result<(), String> {
    let mut scratch = [0u8; 4096];
    while remaining > 0 {
        let chunk = remaining.min(scratch.len());
        reader
            .read_exact(&mut scratch[..chunk])
            .map_err(|e| format!("Truncated capture skip: {e}"))?;
        remaining -= chunk;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub enum CaptureEvent<'a> {
    Packet(RawPacket),
    TlsKeyLog(&'a str),
    MatterKeyLog(&'a str),
}

/// Stream packets from `PCAP`, `PCAPNG`, or `btsnoop` (`*.gz` transparently supported).
pub fn stream_capture_file<F>(path: &Path, mut on_packet: F) -> Result<CaptureMeta, String>
where
    F: FnMut(RawPacket),
{
    stream_capture_file_with_events(path, |ev| {
        if let CaptureEvent::Packet(pkt) = ev {
            on_packet(pkt);
        }
    })
}

/// Stream packets and embedded PCAPNG TLS/DTLS Decryption Secrets Blocks (`TLSK`) in order.
pub fn stream_capture_file_with_events<F>(
    path: &Path,
    mut on_event: F,
) -> Result<CaptureMeta, String>
where
    F: FnMut(CaptureEvent<'_>),
{
    let file = File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let mut buffered = BufReader::with_capacity(64 * 1024, file);
    let mut probe = [0u8; 4];
    let n = buffered
        .read(&mut probe)
        .map_err(|e| format!("read header: {e}"))?;
    if n < 2 {
        return Err("Capture file too small.".into());
    }

    if probe[0] == 0x1F && probe[1] == 0x8B {
        let chained = PrefixedReader::new(probe[..n].to_vec(), buffered);
        let gz = BufReader::with_capacity(64 * 1024, GzDecoder::new(chained));
        let mut meta = stream_decoded(gz, &mut on_event)?;
        meta.gzip_compressed = true;
        return Ok(meta);
    }

    let chained = PrefixedReader::new(probe[..n].to_vec(), buffered);
    stream_decoded(chained, &mut on_event)
}

fn stream_decoded<R: Read, F: FnMut(CaptureEvent<'_>)>(
    mut reader: R,
    on_event: &mut F,
) -> Result<CaptureMeta, String> {
    let mut magic = [0u8; 8];
    if !read_exact_or_eof(&mut reader, &mut magic)? {
        return Err("Empty capture stream.".into());
    }
    let chained = PrefixedReader::new(magic.to_vec(), reader);
    let m32 = [magic[0], magic[1], magic[2], magic[3]];

    if &magic == b"btsnoop\0" {
        stream_btsnoop(chained, &mut |pkt| on_event(CaptureEvent::Packet(pkt)))
    } else if m32 == [0x0A, 0x0D, 0x0D, 0x0A] {
        stream_pcapng(chained, on_event)
    } else if matches!(
        u32::from_le_bytes(m32),
        0xA1B2_C3D4 | 0xA1B2_3C4D | 0xD4C3_B2A1 | 0x4D3C_B2A1
    ) {
        stream_pcap(chained, &mut |pkt| on_event(CaptureEvent::Packet(pkt)))
    } else {
        Err(format!("Unrecognized capture magic {:02x?}.", &magic[..4]))
    }
}

fn stream_pcap<R: Read, F: FnMut(RawPacket)>(
    mut reader: R,
    on_packet: &mut F,
) -> Result<CaptureMeta, String> {
    let mut ghdr = [0u8; 24];
    reader
        .read_exact(&mut ghdr)
        .map_err(|e| format!("Truncated PCAP global header: {e}"))?;

    let (le, nano) = match &ghdr[0..4] {
        [0xD4, 0xC3, 0xB2, 0xA1] => (true, false),
        [0x4D, 0x3C, 0xB2, 0xA1] => (true, true),
        [0xA1, 0xB2, 0xC3, 0xD4] => (false, false),
        [0xA1, 0xB2, 0x3C, 0x4D] => (false, true),
        other => return Err(format!("Invalid PCAP magic {other:02x?}")),
    };
    let link_type = read_u32(&ghdr[20..24], le);
    let mut packet_count = 0usize;
    let mut rhdr = [0u8; 16];

    while read_exact_or_eof(&mut reader, &mut rhdr)? {
        let ts_sec = u64::from(read_u32(&rhdr[0..4], le));
        let ts_sub = u64::from(read_u32(&rhdr[4..8], le));
        let incl_len = read_u32(&rhdr[8..12], le) as usize;
        let orig_len = read_u32(&rhdr[12..16], le);

        if incl_len > 16 * 1024 * 1024 {
            return Err(format!("Unreasonable PCAP record length {incl_len}"));
        }
        let mut data = vec![0u8; incl_len];
        reader
            .read_exact(&mut data)
            .map_err(|e| format!("Truncated PCAP packet body: {e}"))?;

        let timestamp_us = ts_sec.saturating_mul(1_000_000).saturating_add(if nano {
            ts_sub / 1000
        } else {
            ts_sub
        });

        on_packet(RawPacket {
            index: packet_count,
            timestamp_us,
            link_type,
            orig_len,
            flags: 0,
            data,
        });
        packet_count += 1;
    }

    Ok(CaptureMeta {
        format: if nano { "PCAP-ns" } else { "PCAP" }.into(),
        gzip_compressed: false,
        link_types: vec![link_type],
        packet_count,
    })
}

fn stream_pcapng<R: Read, F: FnMut(CaptureEvent<'_>)>(
    mut reader: R,
    on_event: &mut F,
) -> Result<CaptureMeta, String> {
    let mut le = true;
    let mut ifaces: Vec<(u32, u64)> = Vec::new();
    let mut link_types = Vec::new();
    let mut packet_count = 0usize;
    let mut hdr = [0u8; 8];

    while read_exact_or_eof(&mut reader, &mut hdr)? {
        // Peek block_type raw bytes; SHB starts with 0x0A0D0D0A palindromic type
        let raw_type = [hdr[0], hdr[1], hdr[2], hdr[3]];
        if raw_type == [0x0A, 0x0D, 0x0D, 0x0A] {
            let mut shb_head = [0u8; 4];
            reader
                .read_exact(&mut shb_head)
                .map_err(|e| format!("Truncated PCAPNG SHB: {e}"))?;
            // Detect endianness from Byte-Order Magic at offset 8..12
            if shb_head == [0x4D, 0x3C, 0x2B, 0x1A] {
                le = true;
            } else if shb_head == [0x1A, 0x2B, 0x3C, 0x4D] {
                le = false;
            }
            let total_len = read_u32(&hdr[4..8], le) as usize;
            if !(28..=64 * 1024 * 1024).contains(&total_len) {
                return Err(format!("Invalid PCAPNG SHB total_len {total_len}"));
            }
            skip_exact(&mut reader, total_len - 12)?;
            ifaces.clear();
            continue;
        }

        let block_type = read_u32(&hdr[0..4], le);
        let total_len = read_u32(&hdr[4..8], le) as usize;
        if !(12..=64 * 1024 * 1024).contains(&total_len) {
            return Err(format!(
                "Invalid PCAPNG block type 0x{block_type:x} total_len {total_len}"
            ));
        }
        let body_len = total_len - 8;
        let mut body = vec![0u8; body_len];
        reader
            .read_exact(&mut body)
            .map_err(|e| format!("Truncated PCAPNG block body: {e}"))?;
        if body_len < 4 {
            continue;
        }
        let payload = &body[..body_len - 4];

        match block_type {
            1 if payload.len() >= 8 => {
                // Interface Description Block (IDB)
                let lt = u32::from(read_u16(&payload[0..2], le));
                // Default timestamp resolution: 10^-6 (us) unless tsresol option present
                let mut ts_div_us = 1u64;
                let mut opt_off = 8usize;
                while opt_off + 4 <= payload.len() {
                    let code = read_u16(&payload[opt_off..opt_off + 2], le);
                    let olen = read_u16(&payload[opt_off + 2..opt_off + 4], le) as usize;
                    opt_off += 4;
                    if code == 0 {
                        break;
                    }
                    if code == 9 && olen >= 1 && opt_off < payload.len() {
                        let res = payload[opt_off];
                        if (res & 0x80) == 0 && res > 6 {
                            ts_div_us = 10u64.saturating_pow(u32::from(res - 6));
                        }
                    }
                    let padded = (olen + 3) & !3;
                    opt_off = opt_off.saturating_add(padded);
                }
                ifaces.push((lt, ts_div_us.max(1)));
                if !link_types.contains(&lt) {
                    link_types.push(lt);
                }
            }
            6 if payload.len() >= 20 => {
                // Enhanced Packet Block (EPB)
                let iface_id = read_u32(&payload[0..4], le) as usize;
                let ts_hi = u64::from(read_u32(&payload[4..8], le));
                let ts_lo = u64::from(read_u32(&payload[8..12], le));
                let cap_len = read_u32(&payload[12..16], le) as usize;
                let orig_len = read_u32(&payload[16..20], le);
                let (lt, ts_div) = ifaces
                    .get(iface_id)
                    .copied()
                    .unwrap_or((LINKTYPE_ETHERNET, 1));
                let data = payload
                    .get(20..20usize.saturating_add(cap_len))
                    .unwrap_or_default()
                    .to_vec();
                let ts_raw = (ts_hi << 32) | ts_lo;
                on_event(CaptureEvent::Packet(RawPacket {
                    index: packet_count,
                    timestamp_us: ts_raw / ts_div,
                    link_type: lt,
                    orig_len,
                    flags: 0,
                    data,
                }));
                packet_count += 1;
            }
            3 if payload.len() >= 4 => {
                // Simple Packet Block (SPB)
                let orig_len = read_u32(&payload[0..4], le);
                let (lt, _) = ifaces.first().copied().unwrap_or((LINKTYPE_ETHERNET, 1));
                let take = (orig_len as usize).min(payload.len() - 4);
                on_event(CaptureEvent::Packet(RawPacket {
                    index: packet_count,
                    timestamp_us: 0,
                    link_type: lt,
                    orig_len,
                    flags: 0,
                    data: payload[4..4 + take].to_vec(),
                }));
                packet_count += 1;
            }
            2 if payload.len() >= 12 => {
                // Obsolete Packet Block (OPB)
                let iface_id = read_u16(&payload[0..2], le) as usize;
                let cap_len = read_u32(&payload[12..16], le) as usize;
                let orig_len = read_u32(&payload[16..20], le);
                let (lt, _) = ifaces
                    .get(iface_id)
                    .copied()
                    .unwrap_or((LINKTYPE_ETHERNET, 1));
                let data = payload
                    .get(20..20usize.saturating_add(cap_len))
                    .unwrap_or_default()
                    .to_vec();
                on_event(CaptureEvent::Packet(RawPacket {
                    index: packet_count,
                    timestamp_us: 0,
                    link_type: lt,
                    orig_len,
                    flags: 0,
                    data,
                }));
                packet_count += 1;
            }
            0x0000_000A if payload.len() >= 8 => {
                // Decryption Secrets Block (DSB)
                let secrets_type = read_u32(&payload[0..4], le);
                let secrets_len = read_u32(&payload[4..8], le) as usize;
                if let Some(raw_secrets) = payload.get(8..8usize.saturating_add(secrets_len)) {
                    // TLS Key Log: 0x544c534b ("TLSK")
                    if secrets_type == 0x544C_534B {
                        let text = String::from_utf8_lossy(raw_secrets);
                        on_event(CaptureEvent::TlsKeyLog(&text));
                    } else if matches!(secrets_type, 0x4D54_524B | 0x4D41_5454) {
                        // Matter Key Log: "MTRK" / "MATT"
                        let text = String::from_utf8_lossy(raw_secrets);
                        on_event(CaptureEvent::MatterKeyLog(&text));
                    }
                }
            }
            _ => {}
        }
    }

    Ok(CaptureMeta {
        format: "PCAPNG".into(),
        gzip_compressed: false,
        link_types,
        packet_count,
    })
}

fn stream_btsnoop<R: Read, F: FnMut(RawPacket)>(
    mut reader: R,
    on_packet: &mut F,
) -> Result<CaptureMeta, String> {
    let mut hdr = [0u8; 16];
    reader
        .read_exact(&mut hdr)
        .map_err(|e| format!("Truncated btsnoop header: {e}"))?;
    if &hdr[0..8] != b"btsnoop\0" {
        return Err("Invalid btsnoop magic.".into());
    }
    let dl_code = read_u32(&hdr[12..16], false);
    let link_type = match dl_code {
        1001 => LINKTYPE_BTSNOOP_H1,
        1002 => LINKTYPE_BTSNOOP_H4,
        2001 => LINKTYPE_BTSNOOP_BTMON,
        other => 0x1_0000 + other,
    };

    let mut packet_count = 0usize;
    let mut rhdr = [0u8; 24];
    while read_exact_or_eof(&mut reader, &mut rhdr)? {
        let orig_len = read_u32(&rhdr[0..4], false);
        let incl_len = read_u32(&rhdr[4..8], false) as usize;
        let flags = read_u32(&rhdr[8..12], false);
        let ts_raw = read_u64(&rhdr[16..24], false);
        if incl_len > 4 * 1024 * 1024 {
            return Err(format!("Unreasonable btsnoop record len {incl_len}"));
        }
        let mut data = vec![0u8; incl_len];
        reader
            .read_exact(&mut data)
            .map_err(|e| format!("Truncated btsnoop packet: {e}"))?;

        on_packet(RawPacket {
            index: packet_count,
            timestamp_us: ts_raw,
            link_type,
            orig_len,
            flags,
            data,
        });
        packet_count += 1;
    }

    Ok(CaptureMeta {
        format: "btsnoop".into(),
        gzip_compressed: false,
        link_types: vec![link_type],
        packet_count,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression, write::GzEncoder};
    use std::io::Write;

    #[test]
    fn streams_pcap_pcapng_btsnoop_and_gzip() {
        let dir = tempfile::tempdir().unwrap();

        // 1. PCAP
        let pcap_path = dir.path().join("t.pcap.gz");
        let mut pcap = Vec::new();
        pcap.extend_from_slice(&0xA1B2_C3D4u32.to_le_bytes());
        pcap.extend_from_slice(&2u16.to_le_bytes());
        pcap.extend_from_slice(&4u16.to_le_bytes());
        pcap.extend_from_slice(&0i32.to_le_bytes());
        pcap.extend_from_slice(&0u32.to_le_bytes());
        pcap.extend_from_slice(&65535u32.to_le_bytes());
        pcap.extend_from_slice(&LINKTYPE_ETHERNET.to_le_bytes());
        pcap.extend_from_slice(&100u32.to_le_bytes());
        pcap.extend_from_slice(&50u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&4u32.to_le_bytes());
        pcap.extend_from_slice(&[1, 2, 3, 4]);
        let mut enc = GzEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&pcap).unwrap();
        std::fs::write(&pcap_path, enc.finish().unwrap()).unwrap();
        let mut pkts = Vec::new();
        let meta = stream_capture_file(&pcap_path, |p| pkts.push(p)).unwrap();
        assert!(meta.gzip_compressed);
        assert_eq!(meta.format, "PCAP");
        assert_eq!(pkts.len(), 1);
        assert_eq!(pkts[0].data, vec![1, 2, 3, 4]);

        // 2. btsnoop
        let bs_path = dir.path().join("btsnoop.log");
        let mut bs = Vec::new();
        bs.extend_from_slice(b"btsnoop\0");
        bs.extend_from_slice(&1u32.to_be_bytes());
        bs.extend_from_slice(&1002u32.to_be_bytes());
        bs.extend_from_slice(&5u32.to_be_bytes());
        bs.extend_from_slice(&5u32.to_be_bytes());
        bs.extend_from_slice(&1u32.to_be_bytes());
        bs.extend_from_slice(&0u32.to_be_bytes());
        bs.extend_from_slice(&0u64.to_be_bytes());
        bs.extend_from_slice(&[0x01, 0x03, 0x0C, 0x00, 0x00]);
        std::fs::write(&bs_path, bs).unwrap();
        let mut bpkts = Vec::new();
        let bmeta = stream_capture_file(&bs_path, |p| bpkts.push(p)).unwrap();
        assert_eq!(bmeta.format, "btsnoop");
        assert_eq!(bpkts.len(), 1);
        assert_eq!(bpkts[0].link_type, LINKTYPE_BTSNOOP_H4);

        // 3. PCAPNG with DSB (TLSK)
        let ng_path = dir.path().join("dsb.pcapng");
        let mut ng = Vec::new();
        // SHB (28 bytes)
        ng.extend_from_slice(&0x0A0D_0D0Au32.to_le_bytes());
        ng.extend_from_slice(&28u32.to_le_bytes());
        ng.extend_from_slice(&[0x4D, 0x3C, 0x2B, 0x1A]);
        ng.extend_from_slice(&1u16.to_le_bytes());
        ng.extend_from_slice(&0u16.to_le_bytes());
        ng.extend_from_slice(&(-1i64).to_le_bytes());
        ng.extend_from_slice(&28u32.to_le_bytes());
        // DSB ("TLSK" = 0x544c534b)
        let secret = b"CLIENT_RANDOM 00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff aabbccdd\n";
        let pad = (4 - (secret.len() % 4)) % 4;
        let dsb_len = (20 + secret.len() + pad) as u32;
        ng.extend_from_slice(&0x0000_000Au32.to_le_bytes());
        ng.extend_from_slice(&dsb_len.to_le_bytes());
        ng.extend_from_slice(&0x544C_534Bu32.to_le_bytes());
        ng.extend_from_slice(&(secret.len() as u32).to_le_bytes());
        ng.extend_from_slice(secret);
        ng.resize(ng.len() + pad, 0);
        ng.extend_from_slice(&dsb_len.to_le_bytes());
        std::fs::write(&ng_path, ng).unwrap();
        let mut got_secrets = Vec::new();
        let ng_meta = stream_capture_file_with_events(&ng_path, |ev| {
            if let CaptureEvent::TlsKeyLog(s) = ev {
                got_secrets.push(s.to_string());
            }
        })
        .unwrap();
        assert_eq!(ng_meta.format, "PCAPNG");
        assert_eq!(got_secrets.len(), 1);
        assert!(got_secrets[0].contains("CLIENT_RANDOM 00112233"));
    }
}
