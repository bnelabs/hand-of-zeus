#![forbid(unsafe_code)]

use super::{
    DoIpPacket, SomeIpPacket,
    crypto::{TlsHashAlg, aes_gcm_open, chacha20_poly1305_open, hkdf_expand_label, tls12_prf},
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct TlsKeyEntry {
    pub client_random: [u8; 32],
    pub client_random_secret: Option<Vec<u8>>,
    pub client_handshake_secret: Option<Vec<u8>>,
    pub server_handshake_secret: Option<Vec<u8>>,
    pub client_traffic_secret_0: Option<Vec<u8>>,
    pub server_traffic_secret_0: Option<Vec<u8>>,
    pub client_traffic_secret_1: Option<Vec<u8>>,
    pub server_traffic_secret_1: Option<Vec<u8>>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SslKeyLog {
    pub entries: BTreeMap<[u8; 32], TlsKeyEntry>,
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let s = hex.trim();
    if s.is_empty() || !s.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    for i in (0..s.len()).step_by(2) {
        out.push(u8::from_str_radix(&s[i..i + 2], 16).ok()?);
    }
    Some(out)
}

impl SslKeyLog {
    pub fn parse(text: &str) -> Result<Self, String> {
        let mut out = Self::default();
        for raw_line in text.lines() {
            let line = raw_line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let mut parts = line.split_whitespace();
            let Some(label) = parts.next() else {
                continue;
            };
            let Some(cr_hex) = parts.next() else {
                continue;
            };
            let Some(sec_hex) = parts.next() else {
                continue;
            };
            let Some(cr_vec) = decode_hex_bytes(cr_hex) else {
                continue;
            };
            let Ok(cr): Result<[u8; 32], _> = cr_vec.try_into() else {
                continue;
            };
            let Some(sec) = decode_hex_bytes(sec_hex) else {
                continue;
            };
            let entry = out.entries.entry(cr).or_insert_with(|| TlsKeyEntry {
                client_random: cr,
                ..Default::default()
            });
            match label {
                "CLIENT_RANDOM" => entry.client_random_secret = Some(sec),
                "CLIENT_HANDSHAKE_TRAFFIC_SECRET" => entry.client_handshake_secret = Some(sec),
                "SERVER_HANDSHAKE_TRAFFIC_SECRET" => entry.server_handshake_secret = Some(sec),
                "CLIENT_TRAFFIC_SECRET_0" => entry.client_traffic_secret_0 = Some(sec),
                "SERVER_TRAFFIC_SECRET_0" => entry.server_traffic_secret_0 = Some(sec),
                "CLIENT_TRAFFIC_SECRET_1" => entry.client_traffic_secret_1 = Some(sec),
                "SERVER_TRAFFIC_SECRET_1" => entry.server_traffic_secret_1 = Some(sec),
                _ => {}
            }
        }
        Ok(out)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TlsSessionSummary {
    pub session_id: usize,
    pub src_ip: String,
    pub src_port: u16,
    pub dst_ip: String,
    pub dst_port: u16,
    pub tls_version: String,
    pub cipher_suite_id: u16,
    pub cipher_suite_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sni: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub alpn: Option<String>,
    pub decrypted_records: usize,
    pub decrypted_bytes: usize,
    pub auth_tag_failures: usize,
    pub recovered_protocols: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DoIpPacketMeta {
    pub index: usize,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub transport_source: String,
    pub tls_decrypted: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub tls_session_id: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TlsDecryptedChunk {
    pub session_id: usize,
    pub from_client: bool,
    pub src_ip: String,
    pub dst_ip: String,
    pub src_port: u16,
    pub dst_port: u16,
    pub timestamp_s: f64,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Default)]
pub struct TlsDecryptOutput {
    pub sessions: Vec<TlsSessionSummary>,
    pub chunks: Vec<TlsDecryptedChunk>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AeadKind {
    AesGcm,
    ChaCha20Poly1305,
}

#[derive(Clone, Copy, Debug)]
struct CipherSpec {
    name: &'static str,
    hash: TlsHashAlg,
    aead: AeadKind,
    key_len: usize,
}

fn lookup_cipher_suite(id: u16) -> Option<CipherSpec> {
    match id {
        0x1301 => Some(CipherSpec {
            name: "TLS_AES_128_GCM_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::AesGcm,
            key_len: 16,
        }),
        0x1302 => Some(CipherSpec {
            name: "TLS_AES_256_GCM_SHA384",
            hash: TlsHashAlg::Sha384,
            aead: AeadKind::AesGcm,
            key_len: 32,
        }),
        0x1303 => Some(CipherSpec {
            name: "TLS_CHACHA20_POLY1305_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::ChaCha20Poly1305,
            key_len: 32,
        }),
        0xC02F => Some(CipherSpec {
            name: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::AesGcm,
            key_len: 16,
        }),
        0xC02B => Some(CipherSpec {
            name: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::AesGcm,
            key_len: 16,
        }),
        0x009C => Some(CipherSpec {
            name: "TLS_RSA_WITH_AES_128_GCM_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::AesGcm,
            key_len: 16,
        }),
        0xC030 => Some(CipherSpec {
            name: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
            hash: TlsHashAlg::Sha384,
            aead: AeadKind::AesGcm,
            key_len: 32,
        }),
        0xC02C => Some(CipherSpec {
            name: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
            hash: TlsHashAlg::Sha384,
            aead: AeadKind::AesGcm,
            key_len: 32,
        }),
        0x009D => Some(CipherSpec {
            name: "TLS_RSA_WITH_AES_256_GCM_SHA384",
            hash: TlsHashAlg::Sha384,
            aead: AeadKind::AesGcm,
            key_len: 32,
        }),
        0xCCA8 => Some(CipherSpec {
            name: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::ChaCha20Poly1305,
            key_len: 32,
        }),
        0xCCA9 => Some(CipherSpec {
            name: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
            hash: TlsHashAlg::Sha256,
            aead: AeadKind::ChaCha20Poly1305,
            key_len: 32,
        }),
        _ => None,
    }
}

#[derive(Clone, Eq, Ord, PartialEq, PartialOrd)]
struct FlowKey {
    a_ip: String,
    a_port: u16,
    b_ip: String,
    b_port: u16,
}

impl FlowKey {
    fn canonical(src_ip: &str, src_port: u16, dst_ip: &str, dst_port: u16) -> (Self, bool) {
        let fwd = (src_ip, src_port) <= (dst_ip, dst_port);
        if fwd {
            (
                Self {
                    a_ip: src_ip.to_owned(),
                    a_port: src_port,
                    b_ip: dst_ip.to_owned(),
                    b_port: dst_port,
                },
                true,
            )
        } else {
            (
                Self {
                    a_ip: dst_ip.to_owned(),
                    a_port: dst_port,
                    b_ip: src_ip.to_owned(),
                    b_port: src_port,
                },
                false,
            )
        }
    }
}

#[derive(Clone)]
struct TcpSeg {
    ts: f64,
    seq: u32,
    syn: bool,
    payload: Vec<u8>,
}

#[derive(Default)]
struct TcpDirBuffer {
    segs: Vec<TcpSeg>,
}

struct ReassembledStream {
    bytes: Vec<u8>,
    ts_markers: Vec<(usize, f64)>,
}

impl TcpDirBuffer {
    fn reassemble(&self) -> ReassembledStream {
        if self.segs.is_empty() {
            return ReassembledStream {
                bytes: Vec::new(),
                ts_markers: Vec::new(),
            };
        }
        // Choose anchor seq: SYN seq + 1 if SYN seen, else earliest timestamped segment's seq.
        let mut base_seq = self
            .segs
            .iter()
            .find(|s| s.syn)
            .map(|s| s.seq.wrapping_add(1));
        if base_seq.is_none() {
            base_seq = self
                .segs
                .iter()
                .filter(|s| !s.payload.is_empty())
                .map(|s| s.seq)
                .next();
        }
        let Some(mut anchor) = base_seq else {
            return ReassembledStream {
                bytes: Vec::new(),
                ts_markers: Vec::new(),
            };
        };
        // Adjust anchor backwards if an earlier in-window segment exists
        for s in &self.segs {
            if !s.payload.is_empty() {
                let diff = s.seq.wrapping_sub(anchor) as i32;
                if diff < 0 && diff > -1_048_576 {
                    anchor = s.seq;
                }
            }
        }
        let mut ordered: Vec<(usize, f64, &[u8])> = Vec::new();
        for s in &self.segs {
            if s.payload.is_empty() {
                continue;
            }
            let rel = s.seq.wrapping_sub(anchor);
            if rel > 16 * 1024 * 1024 {
                continue;
            }
            ordered.push((rel as usize, s.ts, &s.payload));
        }
        ordered.sort_by_key(|x| x.0);
        let mut bytes = Vec::new();
        let mut ts_markers = Vec::new();
        for (off, ts, payload) in ordered {
            if off > bytes.len() {
                // Gap in TCP capture; stop contiguous stream before uncaptured hole
                break;
            }
            let overlap = bytes.len() - off;
            if overlap < payload.len() {
                ts_markers.push((bytes.len(), ts));
                bytes.extend_from_slice(&payload[overlap..]);
            }
        }
        ReassembledStream { bytes, ts_markers }
    }
}

impl ReassembledStream {
    fn ts_at(&self, offset: usize) -> f64 {
        let idx = self
            .ts_markers
            .partition_point(|&(off, _)| off <= offset)
            .saturating_sub(1);
        self.ts_markers.get(idx).map_or(0.0, |x| x.1)
    }
}

#[derive(Default)]
struct TcpFlow {
    dir_a_to_b: TcpDirBuffer,
    dir_b_to_a: TcpDirBuffer,
}

#[derive(Default)]
pub struct TlsStreamCollector {
    flows: BTreeMap<FlowKey, TcpFlow>,
    dtls_packets: Vec<(f64, String, u16, String, u16, Vec<u8>)>,
}

impl TlsStreamCollector {
    #[allow(clippy::too_many_arguments)]
    pub fn ingest_tcp(
        &mut self,
        ts: f64,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        seq: u32,
        syn: bool,
        payload: &[u8],
    ) {
        if payload.is_empty() && !syn {
            return;
        }
        let (key, a_to_b) = FlowKey::canonical(src_ip, src_port, dst_ip, dst_port);
        let flow = self.flows.entry(key).or_default();
        let dir = if a_to_b {
            &mut flow.dir_a_to_b
        } else {
            &mut flow.dir_b_to_a
        };
        if dir.segs.len() < 65_536 {
            dir.segs.push(TcpSeg {
                ts,
                seq,
                syn,
                payload: payload.to_vec(),
            });
        }
    }

    pub fn ingest_udp(
        &mut self,
        ts: f64,
        src_ip: &str,
        src_port: u16,
        dst_ip: &str,
        dst_port: u16,
        payload: &[u8],
    ) {
        // DTLS 1.0 / 1.2 signature check
        if payload.len() >= 13
            && matches!(payload[0], 0x14..=0x17)
            && payload[1] == 0xFE
            && matches!(payload[2], 0xFD | 0xFF)
            && self.dtls_packets.len() < 65_536
        {
            self.dtls_packets.push((
                ts,
                src_ip.to_owned(),
                src_port,
                dst_ip.to_owned(),
                dst_port,
                payload.to_vec(),
            ));
        }
    }

    pub fn decrypt_all(&self, keylog: &SslKeyLog) -> TlsDecryptOutput {
        let mut out = TlsDecryptOutput::default();
        let mut session_id = 1usize;

        for (key, flow) in &self.flows {
            let s_a = flow.dir_a_to_b.reassemble();
            let s_b = flow.dir_b_to_a.reassemble();
            let a_is_client = looks_like_client_hello(&s_a.bytes);
            let b_is_client = !a_is_client && looks_like_client_hello(&s_b.bytes);
            if !a_is_client && !b_is_client {
                continue;
            }
            let (client_stream, server_stream, c_ip, c_port, s_ip, s_port) = if a_is_client {
                (&s_a, &s_b, &key.a_ip, key.a_port, &key.b_ip, key.b_port)
            } else {
                (&s_b, &s_a, &key.b_ip, key.b_port, &key.a_ip, key.a_port)
            };
            if let Some((summary, mut chunks)) = decrypt_tcp_tls_session(
                session_id,
                c_ip,
                c_port,
                s_ip,
                s_port,
                client_stream,
                server_stream,
                keylog,
            ) {
                session_id += 1;
                out.sessions.push(summary);
                out.chunks.append(&mut chunks);
            }
        }

        if !self.dtls_packets.is_empty() {
            decrypt_dtls_sessions(&self.dtls_packets, keylog, &mut session_id, &mut out);
        }

        out
    }
}

fn looks_like_client_hello(bytes: &[u8]) -> bool {
    bytes.len() >= 10
        && bytes[0] == 0x16
        && bytes[1] == 0x03
        && (0x01..=0x04).contains(&bytes[2])
        && bytes[5] == 0x01
}

struct ClientHelloInfo {
    client_random: [u8; 32],
    sni: Option<String>,
    alpn: Option<String>,
}

struct ServerHelloInfo {
    server_random: [u8; 32],
    cipher_suite: u16,
    is_tls13: bool,
}

fn parse_tls_records(bytes: &[u8]) -> Vec<(usize, u8, [u8; 5], &[u8])> {
    let mut recs = Vec::new();
    let mut off = 0usize;
    while off + 5 <= bytes.len() {
        let ct = bytes[off];
        if !matches!(ct, 20..=23) || bytes[off + 1] != 0x03 {
            break;
        }
        let len = usize::from(u16::from_be_bytes([bytes[off + 3], bytes[off + 4]]));
        if off + 5 + len > bytes.len() {
            break;
        }
        let hdr: [u8; 5] = bytes[off..off + 5].try_into().unwrap();
        recs.push((off, ct, hdr, &bytes[off + 5..off + 5 + len]));
        off += 5 + len;
    }
    recs
}

fn parse_client_hello(records: &[(usize, u8, [u8; 5], &[u8])]) -> Option<ClientHelloInfo> {
    let mut hs_buf = Vec::new();
    for &(_, ct, _, frag) in records {
        if ct != 0x16 {
            continue;
        }
        hs_buf.extend_from_slice(frag);
        if hs_buf.len() >= 4 {
            let msg_len = ((usize::from(hs_buf[1])) << 16)
                | ((usize::from(hs_buf[2])) << 8)
                | usize::from(hs_buf[3]);
            if hs_buf[0] == 0x01 && hs_buf.len() >= 4 + msg_len {
                let body = &hs_buf[4..4 + msg_len];
                if body.len() < 38 {
                    return None;
                }
                let client_random: [u8; 32] = body[2..34].try_into().ok()?;
                let mut p = 34usize;
                let sid_len = usize::from(*body.get(p)?);
                p += 1 + sid_len;
                let cs_len = usize::from(u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]));
                p += 2 + cs_len;
                let cm_len = usize::from(*body.get(p)?);
                p += 1 + cm_len;
                let mut sni = None;
                let mut alpn = None;
                if p + 2 <= body.len() {
                    let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
                    p += 2;
                    let ext_end = (p + ext_len).min(body.len());
                    while p + 4 <= ext_end {
                        let etype = u16::from_be_bytes([body[p], body[p + 1]]);
                        let elen = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
                        p += 4;
                        if p + elen > ext_end {
                            break;
                        }
                        let edata = &body[p..p + elen];
                        if etype == 0x0000 && edata.len() >= 5 {
                            let nlen = usize::from(u16::from_be_bytes([edata[3], edata[4]]));
                            if 5 + nlen <= edata.len() {
                                sni =
                                    Some(String::from_utf8_lossy(&edata[5..5 + nlen]).into_owned());
                            }
                        } else if etype == 0x0010 && edata.len() >= 4 {
                            let plen = usize::from(edata[2]);
                            if 3 + plen <= edata.len() {
                                alpn =
                                    Some(String::from_utf8_lossy(&edata[3..3 + plen]).into_owned());
                            }
                        }
                        p += elen;
                    }
                }
                return Some(ClientHelloInfo {
                    client_random,
                    sni,
                    alpn,
                });
            }
        }
    }
    None
}

fn parse_server_hello(records: &[(usize, u8, [u8; 5], &[u8])]) -> Option<ServerHelloInfo> {
    let mut hs_buf = Vec::new();
    for &(_, ct, _, frag) in records {
        if ct != 0x16 {
            continue;
        }
        hs_buf.extend_from_slice(frag);
        if hs_buf.len() >= 4 {
            let msg_len = ((usize::from(hs_buf[1])) << 16)
                | ((usize::from(hs_buf[2])) << 8)
                | usize::from(hs_buf[3]);
            if hs_buf[0] == 0x02 && hs_buf.len() >= 4 + msg_len {
                let body = &hs_buf[4..4 + msg_len];
                if body.len() < 38 {
                    return None;
                }
                let server_random: [u8; 32] = body[2..34].try_into().ok()?;
                let mut p = 34usize;
                let sid_len = usize::from(*body.get(p)?);
                p += 1 + sid_len;
                let cipher_suite = u16::from_be_bytes([*body.get(p)?, *body.get(p + 1)?]);
                p += 3; // cipher_suite(2) + compression(1)
                let mut is_tls13 = (0x1301..=0x1305).contains(&cipher_suite);
                if p + 2 <= body.len() {
                    let ext_len = usize::from(u16::from_be_bytes([body[p], body[p + 1]]));
                    p += 2;
                    let ext_end = (p + ext_len).min(body.len());
                    while p + 4 <= ext_end {
                        let etype = u16::from_be_bytes([body[p], body[p + 1]]);
                        let elen = usize::from(u16::from_be_bytes([body[p + 2], body[p + 3]]));
                        p += 4;
                        if p + elen > ext_end {
                            break;
                        }
                        if etype == 0x002b && elen >= 2 {
                            let ver = u16::from_be_bytes([body[p], body[p + 1]]);
                            is_tls13 = ver == 0x0304;
                        }
                        p += elen;
                    }
                }
                return Some(ServerHelloInfo {
                    server_random,
                    cipher_suite,
                    is_tls13,
                });
            }
        }
    }
    None
}

#[derive(Clone)]
struct TrafficKeys {
    key: Vec<u8>,
    iv: Vec<u8>,
}

fn derive_tls13_keys(spec: CipherSpec, secret: &[u8]) -> TrafficKeys {
    TrafficKeys {
        key: hkdf_expand_label(spec.hash, secret, b"key", b"", spec.key_len),
        iv: hkdf_expand_label(spec.hash, secret, b"iv", b"", 12),
    }
}

fn xor_seq_nonce(iv_12: &[u8], seq: u64) -> [u8; 12] {
    let mut nonce: [u8; 12] = iv_12[..12].try_into().unwrap();
    let seq_bytes = seq.to_be_bytes();
    for i in 0..8 {
        nonce[4 + i] ^= seq_bytes[i];
    }
    nonce
}

fn open_aead(
    aead: AeadKind,
    key: &[u8],
    nonce: &[u8; 12],
    aad: &[u8],
    ct: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    match aead {
        AeadKind::AesGcm => aes_gcm_open(key, nonce, aad, ct, tag),
        AeadKind::ChaCha20Poly1305 => {
            let k32: [u8; 32] = key
                .try_into()
                .map_err(|_| "ChaCha20 key must be 32 bytes".to_string())?;
            chacha20_poly1305_open(&k32, nonce, aad, ct, tag)
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn decrypt_tls13_direction(
    records: &[(usize, u8, [u8; 5], &[u8])],
    stream: &ReassembledStream,
    spec: CipherSpec,
    hs_secret: Option<&[u8]>,
    app_secret_0: Option<&[u8]>,
    app_secret_1: Option<&[u8]>,
    session_id: usize,
    from_client: bool,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    out_chunks: &mut Vec<TlsDecryptedChunk>,
) -> (usize, usize, usize) {
    let hs_keys = hs_secret.map(|s| derive_tls13_keys(spec, s));
    let app0_keys = app_secret_0.map(|s| derive_tls13_keys(spec, s));
    let app1_keys = app_secret_1.map(|s| derive_tls13_keys(spec, s));

    let mut in_app = hs_keys.is_none();
    let mut key_epoch = 0usize;
    let mut seq = 0u64;
    let mut hs_buf = Vec::new();
    let mut ok_recs = 0usize;
    let mut ok_bytes = 0usize;
    let mut tag_failures = 0usize;

    for &(off, ct, hdr, frag) in records {
        if ct != 0x17 || frag.len() < 17 {
            // Skip plaintext Handshake (0x16) and middlebox ChangeCipherSpec (0x14) without advancing seq.
            continue;
        }
        let ct_slice = &frag[..frag.len() - 16];
        let tag: [u8; 16] = frag[frag.len() - 16..].try_into().unwrap();
        let active = if !in_app {
            hs_keys.as_ref()
        } else if key_epoch == 0 {
            app0_keys.as_ref()
        } else {
            app1_keys.as_ref().or(app0_keys.as_ref())
        };
        let mut decrypted = active.and_then(|k| {
            let nonce = xor_seq_nonce(&k.iv, seq);
            open_aead(spec.aead, &k.key, &nonce, &hdr, ct_slice, &tag).ok()
        });
        if decrypted.is_none()
            && !in_app
            && let Some(k0) = app0_keys.as_ref()
        {
            let nonce0 = xor_seq_nonce(&k0.iv, 0);
            if let Ok(pt) = open_aead(spec.aead, &k0.key, &nonce0, &hdr, ct_slice, &tag) {
                in_app = true;
                seq = 0;
                decrypted = Some(pt);
            }
        }
        if decrypted.is_none()
            && in_app
            && key_epoch == 0
            && let Some(k1) = app1_keys.as_ref()
        {
            let nonce1 = xor_seq_nonce(&k1.iv, 0);
            if let Ok(pt) = open_aead(spec.aead, &k1.key, &nonce1, &hdr, ct_slice, &tag) {
                key_epoch = 1;
                seq = 0;
                decrypted = Some(pt);
            }
        }
        let Some(pt) = decrypted else {
            tag_failures += 1;
            continue;
        };
        seq += 1;
        // Strip trailing zero padding per RFC 8446 §5.2
        let Some(end_pos) = pt.iter().rposition(|&b| b != 0) else {
            continue;
        };
        let inner_ct = pt[end_pos];
        let body = &pt[..end_pos];
        ok_recs += 1;
        if inner_ct == 0x16 {
            hs_buf.extend_from_slice(body);
            let mut hp = 0usize;
            while hp + 4 <= hs_buf.len() {
                let mlen = ((usize::from(hs_buf[hp + 1])) << 16)
                    | ((usize::from(hs_buf[hp + 2])) << 8)
                    | usize::from(hs_buf[hp + 3]);
                if hp + 4 + mlen > hs_buf.len() {
                    break;
                }
                let mtype = hs_buf[hp];
                if mtype == 0x14 && !in_app {
                    // Finished -> switch to application traffic secret 0
                    in_app = true;
                    seq = 0;
                } else if mtype == 0x18 && in_app {
                    // KeyUpdate
                    key_epoch = 1;
                    seq = 0;
                }
                hp += 4 + mlen;
            }
            if hp > 0 {
                hs_buf.drain(..hp);
            }
        } else if inner_ct == 0x17 && !body.is_empty() {
            ok_bytes += body.len();
            out_chunks.push(TlsDecryptedChunk {
                session_id,
                from_client,
                src_ip: src_ip.to_owned(),
                dst_ip: dst_ip.to_owned(),
                src_port,
                dst_port,
                timestamp_s: stream.ts_at(off),
                data: body.to_vec(),
            });
        }
    }
    (ok_recs, ok_bytes, tag_failures)
}

#[allow(clippy::too_many_arguments)]
fn decrypt_tls12_direction(
    records: &[(usize, u8, [u8; 5], &[u8])],
    stream: &ReassembledStream,
    spec: CipherSpec,
    write_key: &[u8],
    write_iv: &[u8],
    session_id: usize,
    from_client: bool,
    src_ip: &str,
    dst_ip: &str,
    src_port: u16,
    dst_port: u16,
    out_chunks: &mut Vec<TlsDecryptedChunk>,
) -> (usize, usize, usize) {
    let mut ccs_active = false;
    let mut seq = 0u64;
    let mut ok_recs = 0usize;
    let mut ok_bytes = 0usize;
    let mut tag_failures = 0usize;

    for &(off, ct, hdr, frag) in records {
        if ct == 0x14 {
            ccs_active = true;
            seq = 0;
            continue;
        }
        if !ccs_active {
            continue;
        }
        let (nonce, ct_slice, tag) = match spec.aead {
            AeadKind::AesGcm => {
                if frag.len() < 8 + 16 {
                    continue;
                }
                let mut nonce = [0u8; 12];
                nonce[..4].copy_from_slice(&write_iv[..4]);
                nonce[4..12].copy_from_slice(&frag[..8]);
                let ct_end = frag.len() - 16;
                (nonce, &frag[8..ct_end], frag[ct_end..].try_into().unwrap())
            }
            AeadKind::ChaCha20Poly1305 => {
                if frag.len() < 16 {
                    continue;
                }
                let nonce = xor_seq_nonce(write_iv, seq);
                let ct_end = frag.len() - 16;
                (nonce, &frag[..ct_end], frag[ct_end..].try_into().unwrap())
            }
        };
        let mut aad = [0u8; 13];
        aad[..8].copy_from_slice(&seq.to_be_bytes());
        aad[8] = ct;
        aad[9] = hdr[1];
        aad[10] = hdr[2];
        aad[11..13].copy_from_slice(&(ct_slice.len() as u16).to_be_bytes());
        match open_aead(spec.aead, write_key, &nonce, &aad, ct_slice, &tag) {
            Ok(pt) => {
                seq += 1;
                ok_recs += 1;
                if ct == 0x17 && !pt.is_empty() {
                    ok_bytes += pt.len();
                    out_chunks.push(TlsDecryptedChunk {
                        session_id,
                        from_client,
                        src_ip: src_ip.to_owned(),
                        dst_ip: dst_ip.to_owned(),
                        src_port,
                        dst_port,
                        timestamp_s: stream.ts_at(off),
                        data: pt,
                    });
                }
            }
            Err(_) => {
                tag_failures += 1;
                seq += 1;
            }
        }
    }
    (ok_recs, ok_bytes, tag_failures)
}

#[allow(clippy::too_many_arguments)]
fn decrypt_tcp_tls_session(
    session_id: usize,
    c_ip: &str,
    c_port: u16,
    s_ip: &str,
    s_port: u16,
    client_stream: &ReassembledStream,
    server_stream: &ReassembledStream,
    keylog: &SslKeyLog,
) -> Option<(TlsSessionSummary, Vec<TlsDecryptedChunk>)> {
    let c_recs = parse_tls_records(&client_stream.bytes);
    let s_recs = parse_tls_records(&server_stream.bytes);
    let ch = parse_client_hello(&c_recs)?;
    let sh = parse_server_hello(&s_recs)?;
    let spec = lookup_cipher_suite(sh.cipher_suite)?;
    let keys = keylog.entries.get(&ch.client_random)?;

    let mut chunks = Vec::new();
    let (c_ok, c_bytes, c_fail, s_ok, s_bytes, s_fail, ver_label) = if sh.is_tls13 {
        let (cr, cb, cf) = decrypt_tls13_direction(
            &c_recs,
            client_stream,
            spec,
            keys.client_handshake_secret.as_deref(),
            keys.client_traffic_secret_0.as_deref(),
            keys.client_traffic_secret_1.as_deref(),
            session_id,
            true,
            c_ip,
            s_ip,
            c_port,
            s_port,
            &mut chunks,
        );
        let (sr, sb, sf) = decrypt_tls13_direction(
            &s_recs,
            server_stream,
            spec,
            keys.server_handshake_secret.as_deref(),
            keys.server_traffic_secret_0.as_deref(),
            keys.server_traffic_secret_1.as_deref(),
            session_id,
            false,
            s_ip,
            c_ip,
            s_port,
            c_port,
            &mut chunks,
        );
        (cr, cb, cf, sr, sb, sf, "TLS 1.3")
    } else {
        let master = keys.client_random_secret.as_deref()?;
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&sh.server_random);
        seed[32..64].copy_from_slice(&ch.client_random);
        let iv_len = match spec.aead {
            AeadKind::AesGcm => 4usize,
            AeadKind::ChaCha20Poly1305 => 12usize,
        };
        let kb_len = 2 * spec.key_len + 2 * iv_len;
        let kb = tls12_prf(spec.hash, master, b"key expansion", &seed, kb_len);
        let c_key = &kb[0..spec.key_len];
        let s_key = &kb[spec.key_len..2 * spec.key_len];
        let c_iv = &kb[2 * spec.key_len..2 * spec.key_len + iv_len];
        let s_iv = &kb[2 * spec.key_len + iv_len..2 * spec.key_len + 2 * iv_len];

        let (cr, cb, cf) = decrypt_tls12_direction(
            &c_recs,
            client_stream,
            spec,
            c_key,
            c_iv,
            session_id,
            true,
            c_ip,
            s_ip,
            c_port,
            s_port,
            &mut chunks,
        );
        let (sr, sb, sf) = decrypt_tls12_direction(
            &s_recs,
            server_stream,
            spec,
            s_key,
            s_iv,
            session_id,
            false,
            s_ip,
            c_ip,
            s_port,
            c_port,
            &mut chunks,
        );
        (cr, cb, cf, sr, sb, sf, "TLS 1.2")
    };

    chunks.sort_by(|a, b| a.timestamp_s.total_cmp(&b.timestamp_s));
    let summary = TlsSessionSummary {
        session_id,
        src_ip: c_ip.to_owned(),
        src_port: c_port,
        dst_ip: s_ip.to_owned(),
        dst_port: s_port,
        tls_version: ver_label.into(),
        cipher_suite_id: sh.cipher_suite,
        cipher_suite_name: spec.name.into(),
        sni: ch.sni,
        alpn: ch.alpn,
        decrypted_records: c_ok + s_ok,
        decrypted_bytes: c_bytes + s_bytes,
        auth_tag_failures: c_fail + s_fail,
        recovered_protocols: Vec::new(),
    };
    Some((summary, chunks))
}

type DtlsPacketTuple = (f64, String, u16, String, u16, Vec<u8>);
type DtlsRecordEntry = (f64, bool, u8, u16, [u8; 6], Vec<u8>);
type DissectedSomeIpTuple = (SomeIpPacket, usize, String, String, u16, u16);

fn decrypt_dtls_sessions(
    packets: &[DtlsPacketTuple],
    keylog: &SslKeyLog,
    next_session_id: &mut usize,
    out: &mut TlsDecryptOutput,
) {
    struct DtlsHand {
        c_ip: String,
        c_port: u16,
        s_ip: String,
        s_port: u16,
        client_random: Option<[u8; 32]>,
        server_random: Option<[u8; 32]>,
        cipher_suite: Option<u16>,
        records: Vec<DtlsRecordEntry>,
    }
    let mut flows: BTreeMap<FlowKey, DtlsHand> = BTreeMap::new();
    for (ts, sip, sport, dip, dport, pkt) in packets {
        let (key, a_to_b) = FlowKey::canonical(sip, *sport, dip, *dport);
        let entry = flows.entry(key).or_insert_with(|| DtlsHand {
            c_ip: sip.clone(),
            c_port: *sport,
            s_ip: dip.clone(),
            s_port: *dport,
            client_random: None,
            server_random: None,
            cipher_suite: None,
            records: Vec::new(),
        });
        let mut p = 0usize;
        while p + 13 <= pkt.len() {
            let ct = pkt[p];
            if pkt[p + 1] != 0xFE {
                break;
            }
            let epoch = u16::from_be_bytes([pkt[p + 3], pkt[p + 4]]);
            let seq6: [u8; 6] = pkt[p + 5..p + 11].try_into().unwrap();
            let rlen = usize::from(u16::from_be_bytes([pkt[p + 11], pkt[p + 12]]));
            if p + 13 + rlen > pkt.len() {
                break;
            }
            let frag = &pkt[p + 13..p + 13 + rlen];
            if epoch == 0 && ct == 0x16 && frag.len() >= 12 + 38 {
                let htype = frag[0];
                if htype == 0x01 && entry.client_random.is_none() {
                    if let Ok(cr) = frag[14..46].try_into() {
                        entry.client_random = Some(cr);
                        entry.c_ip = sip.clone();
                        entry.c_port = *sport;
                        entry.s_ip = dip.clone();
                        entry.s_port = *dport;
                    }
                } else if htype == 0x02
                    && frag.len() >= 12 + 38
                    && let Ok(sr) = frag[14..46].try_into()
                {
                    entry.server_random = Some(sr);
                    let sid_len = usize::from(frag[46]);
                    let cs_off = 47 + sid_len;
                    if cs_off + 2 <= frag.len() {
                        entry.cipher_suite =
                            Some(u16::from_be_bytes([frag[cs_off], frag[cs_off + 1]]));
                    }
                }
            }
            let from_client = if entry.c_ip == *sip && entry.c_port == *sport {
                true
            } else if entry.s_ip == *sip && entry.s_port == *sport {
                false
            } else {
                a_to_b
            };
            if epoch >= 1 {
                entry
                    .records
                    .push((*ts, from_client, ct, epoch, seq6, frag.to_vec()));
            }
            p += 13 + rlen;
        }
    }

    for (_, hand) in flows {
        let (Some(cr), Some(sr), Some(cs)) =
            (hand.client_random, hand.server_random, hand.cipher_suite)
        else {
            continue;
        };
        let Some(spec) = lookup_cipher_suite(cs) else {
            continue;
        };
        let Some(master) = keylog
            .entries
            .get(&cr)
            .and_then(|e| e.client_random_secret.as_deref())
        else {
            continue;
        };
        let mut seed = [0u8; 64];
        seed[..32].copy_from_slice(&sr);
        seed[32..64].copy_from_slice(&cr);
        let iv_len = match spec.aead {
            AeadKind::AesGcm => 4usize,
            AeadKind::ChaCha20Poly1305 => 12usize,
        };
        let kb = tls12_prf(
            spec.hash,
            master,
            b"key expansion",
            &seed,
            2 * spec.key_len + 2 * iv_len,
        );
        let c_key = &kb[0..spec.key_len];
        let s_key = &kb[spec.key_len..2 * spec.key_len];
        let c_iv = &kb[2 * spec.key_len..2 * spec.key_len + iv_len];
        let s_iv = &kb[2 * spec.key_len + iv_len..2 * spec.key_len + 2 * iv_len];

        let sid = *next_session_id;
        *next_session_id += 1;
        let mut ok_recs = 0usize;
        let mut ok_bytes = 0usize;
        let mut failures = 0usize;
        for (ts, from_client, ct, epoch, seq6, frag) in hand.records {
            let (key, iv) = if from_client {
                (c_key, c_iv)
            } else {
                (s_key, s_iv)
            };
            let (nonce, ct_slice, tag) = match spec.aead {
                AeadKind::AesGcm => {
                    if frag.len() < 8 + 16 {
                        continue;
                    }
                    let mut n = [0u8; 12];
                    n[..4].copy_from_slice(&iv[..4]);
                    n[4..12].copy_from_slice(&frag[..8]);
                    let end = frag.len() - 16;
                    (n, &frag[8..end], frag[end..].try_into().unwrap())
                }
                AeadKind::ChaCha20Poly1305 => {
                    if frag.len() < 16 {
                        continue;
                    }
                    let mut seq_val = 0u64;
                    for &b in &seq6 {
                        seq_val = (seq_val << 8) | u64::from(b);
                    }
                    let mut n = xor_seq_nonce(iv, seq_val);
                    n[4] ^= (epoch >> 8) as u8;
                    n[5] ^= (epoch & 0xFF) as u8;
                    let end = frag.len() - 16;
                    (n, &frag[..end], frag[end..].try_into().unwrap())
                }
            };
            let mut aad = [0u8; 13];
            aad[..2].copy_from_slice(&epoch.to_be_bytes());
            aad[2..8].copy_from_slice(&seq6);
            aad[8] = ct;
            aad[9] = 0xFE;
            aad[10] = 0xFD;
            aad[11..13].copy_from_slice(&(ct_slice.len() as u16).to_be_bytes());
            match open_aead(spec.aead, key, &nonce, &aad, ct_slice, &tag) {
                Ok(pt) => {
                    ok_recs += 1;
                    if ct == 0x17 && !pt.is_empty() {
                        ok_bytes += pt.len();
                        let (sip, sport, dip, dport) = if from_client {
                            (&hand.c_ip, hand.c_port, &hand.s_ip, hand.s_port)
                        } else {
                            (&hand.s_ip, hand.s_port, &hand.c_ip, hand.c_port)
                        };
                        out.chunks.push(TlsDecryptedChunk {
                            session_id: sid,
                            from_client,
                            src_ip: sip.clone(),
                            dst_ip: dip.clone(),
                            src_port: sport,
                            dst_port: dport,
                            timestamp_s: ts,
                            data: pt,
                        });
                    }
                }
                Err(_) => failures += 1,
            }
        }
        out.sessions.push(TlsSessionSummary {
            session_id: sid,
            src_ip: hand.c_ip,
            src_port: hand.c_port,
            dst_ip: hand.s_ip,
            dst_port: hand.s_port,
            tls_version: "DTLS 1.2".into(),
            cipher_suite_id: cs,
            cipher_suite_name: spec.name.into(),
            sni: None,
            alpn: None,
            decrypted_records: ok_recs,
            decrypted_bytes: ok_bytes,
            auth_tag_failures: failures,
            recovered_protocols: Vec::new(),
        });
    }
}

/// Extract framed DoIP and SOME/IP messages from reassembled plaintext chunks of a TLS session.
pub fn dissect_decrypted_stream_chunks(
    chunks: &[TlsDecryptedChunk],
    session_id: usize,
) -> (Vec<(DoIpPacket, DoIpPacketMeta)>, Vec<DissectedSomeIpTuple>) {
    let mut doips = Vec::new();
    let mut someips = Vec::new();

    for dir in [true, false] {
        let mut buf = Vec::new();
        let mut spans: Vec<(usize, usize, f64, &TlsDecryptedChunk)> = Vec::new();
        for ch in chunks
            .iter()
            .filter(|c| c.session_id == session_id && c.from_client == dir)
        {
            let start = buf.len();
            buf.extend_from_slice(&ch.data);
            spans.push((start, buf.len(), ch.timestamp_s, ch));
        }
        let mut p = 0usize;
        while p + 8 <= buf.len() {
            let chunk_ref = spans
                .iter()
                .find(|(s, e, _, _)| p >= *s && p < *e)
                .map(|x| (x.2, x.3));
            let Some((ts, ch)) = chunk_ref else {
                break;
            };
            // Check DoIP: proto_ver ^ inv_ver == 0xFF and plausible payload_type
            let is_doip = (buf[p] ^ buf[p + 1]) == 0xFF
                && matches!(
                    u16::from_be_bytes([buf[p + 2], buf[p + 3]]),
                    0x0001..=0x0008 | 0x8001 | 0x8002 | 0x8003
                );
            if is_doip {
                let plen =
                    u32::from_be_bytes([buf[p + 4], buf[p + 5], buf[p + 6], buf[p + 7]]) as usize;
                if 8usize
                    .checked_add(plen)
                    .is_some_and(|end| p + end <= buf.len())
                {
                    let payload_type = u16::from_be_bytes([buf[p + 2], buf[p + 3]]);
                    let body = &buf[p + 8..p + 8 + plen];
                    let (sa, ta, uds) = if payload_type == 0x8001 && body.len() >= 4 {
                        (
                            Some(u16::from_be_bytes([body[0], body[1]])),
                            Some(u16::from_be_bytes([body[2], body[3]])),
                            body[4..].to_vec(),
                        )
                    } else {
                        (None, None, Vec::new())
                    };
                    doips.push((
                        DoIpPacket {
                            timestamp_s: ts,
                            proto_ver: buf[p],
                            payload_type,
                            source_addr: sa,
                            target_addr: ta,
                            uds_payload: uds,
                        },
                        DoIpPacketMeta {
                            index: 0,
                            src_ip: ch.src_ip.clone(),
                            dst_ip: ch.dst_ip.clone(),
                            src_port: ch.src_port,
                            dst_port: ch.dst_port,
                            transport_source: "tls".into(),
                            tls_decrypted: true,
                            tls_session_id: Some(session_id),
                        },
                    ));
                    p += 8 + plen;
                    continue;
                }
            }
            // Check SOME/IP: 16B header, length >= 8, total = 8 + length
            if p + 16 <= buf.len() {
                let someip_len =
                    u32::from_be_bytes([buf[p + 4], buf[p + 5], buf[p + 6], buf[p + 7]]) as usize;
                if (8..=1_048_576).contains(&someip_len) && p + 8 + someip_len <= buf.len() {
                    let pkt = SomeIpPacket {
                        timestamp_s: ts,
                        service_id: u16::from_be_bytes([buf[p], buf[p + 1]]),
                        method_id: u16::from_be_bytes([buf[p + 2], buf[p + 3]]),
                        client_id: u16::from_be_bytes([buf[p + 8], buf[p + 9]]),
                        session_id: u16::from_be_bytes([buf[p + 10], buf[p + 11]]),
                        proto_ver: buf[p + 12],
                        iface_ver: buf[p + 13],
                        msg_type: buf[p + 14],
                        return_code: buf[p + 15],
                        payload: buf[p + 16..p + 8 + someip_len].to_vec(),
                    };
                    someips.push((
                        pkt,
                        session_id,
                        ch.src_ip.clone(),
                        ch.dst_ip.clone(),
                        ch.src_port,
                        ch.dst_port,
                    ));
                    p += 8 + someip_len;
                    continue;
                }
            }
            break;
        }
    }
    (doips, someips)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::automotive::crypto::{Aes128, AesCipher};

    fn aes128_gcm_seal(
        key: &[u8; 16],
        nonce: &[u8; 12],
        aad: &[u8],
        pt: &[u8],
    ) -> (Vec<u8>, [u8; 16]) {
        // Test helper using our verified Aes128 cipher for synthetic TLS 1.2/1.3 roundtrip test.
        let cipher = Aes128::new(key);
        let h = cipher.encrypt_block([0u8; 16]);
        let mut j0 = [0u8; 16];
        j0[..12].copy_from_slice(nonce);
        j0[15] = 1;
        let mut icb = j0;
        let val = u32::from_be_bytes(icb[12..16].try_into().unwrap()).wrapping_add(1);
        icb[12..16].copy_from_slice(&val.to_be_bytes());
        let mut ct = Vec::with_capacity(pt.len());
        let mut cb = icb;
        for chunk in pt.chunks(16) {
            let mask = cipher.encrypt_block(cb);
            for (&b, &m) in chunk.iter().zip(mask.iter()) {
                ct.push(b ^ m);
            }
            let v = u32::from_be_bytes(cb[12..16].try_into().unwrap()).wrapping_add(1);
            cb[12..16].copy_from_slice(&v.to_be_bytes());
        }
        // Compute GHASH
        let gf = |x: [u8; 16], y: [u8; 16]| -> [u8; 16] {
            let xv = u128::from_be_bytes(x);
            let mut vv = u128::from_be_bytes(y);
            let mut zv = 0u128;
            for i in 0..128 {
                if (xv >> (127 - i)) & 1 != 0 {
                    zv ^= vv;
                }
                let lsb = vv & 1;
                vv >>= 1;
                if lsb != 0 {
                    vv ^= 0xE1u128 << 120;
                }
            }
            zv.to_be_bytes()
        };
        let mut y = [0u8; 16];
        for s in [aad, ct.as_slice()] {
            for chunk in s.chunks(16) {
                for (d, &b) in y.iter_mut().zip(chunk.iter()) {
                    *d ^= b;
                }
                y = gf(y, h);
            }
        }
        let mut lb = [0u8; 16];
        lb[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
        lb[8..].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
        for i in 0..16 {
            y[i] ^= lb[i];
        }
        y = gf(y, h);
        let j0_mask = AesCipher::from_slice(key).unwrap().encrypt_block(j0);
        let mut tag = [0u8; 16];
        for i in 0..16 {
            tag[i] = y[i] ^ j0_mask[i];
        }
        (ct, tag)
    }

    #[test]
    fn decrypts_tls13_doip_stream_with_sslkeylogfile() {
        let cr = [0x11u8; 32];
        let sr = [0x22u8; 32];
        let c_hs = [0x33u8; 32];
        let c_app = [0x44u8; 32];
        let hex = |b: &[u8]| b.iter().map(|x| format!("{x:02x}")).collect::<String>();
        let keylog_txt = format!(
            "CLIENT_HANDSHAKE_TRAFFIC_SECRET {} {}\nCLIENT_TRAFFIC_SECRET_0 {} {}\n",
            hex(&cr),
            hex(&c_hs),
            hex(&cr),
            hex(&c_app),
        );
        let keylog = SslKeyLog::parse(&keylog_txt).unwrap();

        // Build minimal ClientHello + ServerHello (TLS 1.3 0x1301)
        let mut ch_body = vec![0x03, 0x03];
        ch_body.extend_from_slice(&cr);
        ch_body.extend_from_slice(&[0x00, 0x00, 0x02, 0x13, 0x01, 0x01, 0x00]);
        let mut ch = vec![0x01, 0x00, 0x00, ch_body.len() as u8];
        ch.extend_from_slice(&ch_body);
        let mut c_bytes = vec![0x16, 0x03, 0x01, 0x00, ch.len() as u8];
        c_bytes.extend_from_slice(&ch);
        // Dummy middlebox CCS (must be skipped without advancing seq!)
        c_bytes.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);

        let spec = lookup_cipher_suite(0x1301).unwrap();
        let hk = derive_tls13_keys(spec, &c_hs);
        let ak = derive_tls13_keys(spec, &c_app);

        // Encrypted Finished (inner type 0x16)
        let fin_inner = [0x14u8, 0, 0, 2, 0xaa, 0xbb, 0x16];
        let fin_hdr = [0x17, 0x03, 0x03, 0, (fin_inner.len() + 16) as u8];
        let (fin_ct, fin_tag) = aes128_gcm_seal(
            hk.key.as_slice().try_into().unwrap(),
            &xor_seq_nonce(&hk.iv, 0),
            &fin_hdr,
            &fin_inner,
        );
        c_bytes.extend_from_slice(&fin_hdr);
        c_bytes.extend_from_slice(&fin_ct);
        c_bytes.extend_from_slice(&fin_tag);

        // Encrypted DoIP Diagnostic Message (UDS 0x2E F1 90 AA BB)
        let doip_msg = [
            0x02u8, 0xFD, 0x80, 0x01, 0, 0, 0, 9, 0x0E, 0x80, 0x10, 0x01, 0x2E, 0xF1, 0x90, 0xAA,
            0xBB,
        ];
        let mut app_inner = doip_msg.to_vec();
        app_inner.push(0x17);
        let app_hdr = [0x17, 0x03, 0x03, 0, (app_inner.len() + 16) as u8];
        let (app_ct, app_tag) = aes128_gcm_seal(
            ak.key.as_slice().try_into().unwrap(),
            &xor_seq_nonce(&ak.iv, 0),
            &app_hdr,
            &app_inner,
        );
        c_bytes.extend_from_slice(&app_hdr);
        c_bytes.extend_from_slice(&app_ct);
        c_bytes.extend_from_slice(&app_tag);

        let mut sh_body = vec![0x03, 0x03];
        sh_body.extend_from_slice(&sr);
        sh_body.extend_from_slice(&[0x00, 0x13, 0x01, 0x00]);
        sh_body.extend_from_slice(&[0x00, 0x06, 0x00, 0x2b, 0x00, 0x02, 0x03, 0x04]);
        let mut sh = vec![0x02, 0x00, 0x00, sh_body.len() as u8];
        sh.extend_from_slice(&sh_body);
        let mut s_bytes = vec![0x16, 0x03, 0x03, 0x00, sh.len() as u8];
        s_bytes.extend_from_slice(&sh);

        let mut collector = TlsStreamCollector::default();
        collector.ingest_tcp(
            0.1,
            "10.0.0.5",
            45000,
            "10.0.0.10",
            3496,
            1,
            false,
            &c_bytes,
        );
        collector.ingest_tcp(
            0.2,
            "10.0.0.10",
            3496,
            "10.0.0.5",
            45000,
            1,
            false,
            &s_bytes,
        );
        let out = collector.decrypt_all(&keylog);
        assert_eq!(out.sessions.len(), 1);
        assert_eq!(out.sessions[0].tls_version, "TLS 1.3");
        assert_eq!(out.sessions[0].auth_tag_failures, 0);
        let (doips, _) = dissect_decrypted_stream_chunks(&out.chunks, 1);
        assert_eq!(doips.len(), 1);
        assert_eq!(doips[0].0.uds_payload, vec![0x2E, 0xF1, 0x90, 0xAA, 0xBB]);
        assert!(doips[0].1.tls_decrypted);
    }
}
