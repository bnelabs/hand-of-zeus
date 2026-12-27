#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` authenticated encrypted sync channel using ephemeral NIST P-256 ECDH,
//! RFC 5869 HKDF-SHA256, and NIST SP 800-38D AES-256-GCM length-prefixed framing (`ZENC`).

use p256::{
    AffinePoint, NistP256, ProjectivePoint, Scalar,
    elliptic_curve::{
        Field, Group, PrimeField,
        sec1::{FromSec1Point, Sec1Point, ToSec1Point},
    },
};
use sha2::{Digest, Sha256};
use std::io::{self, Read, Write};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{SystemTime, UNIX_EPOCH};

pub const ZENC_MAGIC: [u8; 4] = *b"ZENC";
pub const ZENC_VERSION: u8 = 1;
pub const MAX_ZENC_FRAME_BYTES: usize = 1024 * 1024;

static ENTROPY_COUNTER: AtomicU64 = AtomicU64::new(0x9E37_79B9_7F4A_7C15);

fn fill_random_bytes(out: &mut [u8]) {
    if getrandom::fill(out).is_ok() {
        return;
    }
    if let Ok(mut f) = std::fs::File::open("/dev/urandom")
        && f.read_exact(out).is_ok()
    {
        return;
    }
    let mut filled = 0usize;
    while filled < out.len() {
        let ctr = ENTROPY_COUNTER.fetch_add(1, Ordering::Relaxed);
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let pid = u64::from(std::process::id());
        let stack_hint = (out.as_ptr() as usize) as u64;
        let mut h = Sha256::new();
        h.update(ctr.to_le_bytes());
        h.update(now.to_le_bytes());
        h.update(pid.to_le_bytes());
        h.update(stack_hint.to_le_bytes());
        let dig = h.finalize();
        let take = (out.len() - filled).min(32);
        out[filled..filled + take].copy_from_slice(&dig[..take]);
        filled += take;
    }
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        let d = Sha256::digest(key);
        k0[..32].copy_from_slice(&d);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    inner.update(data);
    let inner_dig = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_dig);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Pure-Rust RFC 5869 HKDF-SHA256 extract.
pub fn hkdf_sha256_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let effective_salt: &[u8] = if salt.is_empty() { &[0u8; 32] } else { salt };
    hmac_sha256(effective_salt, ikm)
}

/// Pure-Rust RFC 5869 HKDF-SHA256 expand (`okm_len <= 255 * 32`).
pub fn hkdf_sha256_expand(prk: &[u8; 32], info: &[u8], okm_len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(okm_len);
    let mut prev: Vec<u8> = Vec::new();
    let mut counter = 1u8;
    while out.len() < okm_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha256(prk, &msg);
        prev = block.to_vec();
        let take = (okm_len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        if counter == u8::MAX {
            break;
        }
        counter += 1;
    }
    out
}

pub use crate::aes::{aes256_gcm_decrypt, aes256_gcm_encrypt};

/// Ephemeral NIST P-256 ECDH keypair producing an uncompressed 65-byte SEC1 public point.
pub struct EphemeralP256Keypair {
    scalar: Scalar,
    pub public_sec1: [u8; 65],
}

impl EphemeralP256Keypair {
    pub fn generate() -> Self {
        loop {
            let mut raw = [0u8; 32];
            fill_random_bytes(&mut raw);
            let scalar_opt: Option<Scalar> = Scalar::from_repr(raw.into()).into();
            if let Some(scalar) = scalar_opt
                && !bool::from(scalar.is_zero())
            {
                let pub_aff = ProjectivePoint::mul_by_generator(&scalar).to_affine();
                let enc = pub_aff.to_sec1_point(false);
                if enc.as_bytes().len() == 65 {
                    let mut public_sec1 = [0u8; 65];
                    public_sec1.copy_from_slice(enc.as_bytes());
                    return Self {
                        scalar,
                        public_sec1,
                    };
                }
            }
        }
    }

    pub fn ecdh_shared_secret(&self, peer_sec1: &[u8; 65]) -> Result<[u8; 32], String> {
        let enc = Sec1Point::<NistP256>::from_bytes(peer_sec1)
            .map_err(|_| "Invalid P-256 SEC1 public key encoding.".to_string())?;
        let peer_opt: Option<AffinePoint> = AffinePoint::from_sec1_point(&enc).into();
        let peer_aff = peer_opt.ok_or("Peer P-256 public key is not on curve.")?;
        let shared = (ProjectivePoint::from(peer_aff) * self.scalar).to_affine();
        if shared.to_sec1_point(false).is_identity() {
            return Err("P-256 ECDH yielded identity point.".into());
        }
        let shared_enc = shared.to_sec1_point(false);
        let bytes = shared_enc.as_bytes();
        if bytes.len() != 65 {
            return Err("Unexpected P-256 shared point size.".into());
        }
        let mut out = [0u8; 32];
        out.copy_from_slice(&bytes[1..33]);
        Ok(out)
    }
}

struct SessionKeys {
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_iv: [u8; 12],
    rx_iv: [u8; 12],
    server_finished: [u8; 16],
}

fn derive_session_keys(
    shared_x: &[u8; 32],
    client_pub: &[u8; 65],
    client_nonce: &[u8; 16],
    server_pub: &[u8; 65],
    server_nonce: &[u8; 16],
    is_client: bool,
) -> SessionKeys {
    let mut transcript = Vec::with_capacity(5 + 65 + 16 + 65 + 16);
    transcript.extend_from_slice(&ZENC_MAGIC);
    transcript.push(ZENC_VERSION);
    transcript.extend_from_slice(client_pub);
    transcript.extend_from_slice(client_nonce);
    transcript.extend_from_slice(server_pub);
    transcript.extend_from_slice(server_nonce);
    let transcript_hash: [u8; 32] = Sha256::digest(&transcript).into();

    let prk = hkdf_sha256_extract(&transcript_hash, shared_x);
    let okm = hkdf_sha256_expand(&prk, b"zeus-sync-zenc-v1-keys", 32 + 32 + 12 + 12 + 32);
    let mut c2s_key = [0u8; 32];
    let mut s2c_key = [0u8; 32];
    let mut c2s_iv = [0u8; 12];
    let mut s2c_iv = [0u8; 12];
    let mut finish_key = [0u8; 32];
    c2s_key.copy_from_slice(&okm[0..32]);
    s2c_key.copy_from_slice(&okm[32..64]);
    c2s_iv.copy_from_slice(&okm[64..76]);
    s2c_iv.copy_from_slice(&okm[76..88]);
    finish_key.copy_from_slice(&okm[88..120]);

    let (_, server_finished) = aes256_gcm_encrypt(&finish_key, &s2c_iv, &transcript_hash, &[]);

    if is_client {
        SessionKeys {
            tx_key: c2s_key,
            rx_key: s2c_key,
            tx_iv: c2s_iv,
            rx_iv: s2c_iv,
            server_finished,
        }
    } else {
        SessionKeys {
            tx_key: s2c_key,
            rx_key: c2s_key,
            tx_iv: s2c_iv,
            rx_iv: c2s_iv,
            server_finished,
        }
    }
}

fn xor_seq_nonce(base_iv: &[u8; 12], seq: u64) -> [u8; 12] {
    let mut n = *base_iv;
    let s = seq.to_be_bytes();
    for i in 0..8 {
        n[4 + i] ^= s[i];
    }
    n
}

/// Encrypt a single authenticated `ZENC` transport frame:
/// `u32_be(pt.len()) || ciphertext || gcm_tag(16B)`.
pub fn encode_zenc_frame(key: &[u8; 32], base_iv: &[u8; 12], seq: u64, pt: &[u8]) -> Vec<u8> {
    let nonce = xor_seq_nonce(base_iv, seq);
    let aad = seq.to_be_bytes();
    let (ct, tag) = aes256_gcm_encrypt(key, &nonce, &aad, pt);
    let mut out = Vec::with_capacity(4 + ct.len() + 16);
    out.extend_from_slice(&(ct.len() as u32).to_be_bytes());
    out.extend_from_slice(&ct);
    out.extend_from_slice(&tag);
    out
}

/// Decrypt and authenticate a single `ZENC` transport frame, rejecting any tag or length forgery.
pub fn decode_zenc_frame(
    key: &[u8; 32],
    base_iv: &[u8; 12],
    seq: u64,
    frame: &[u8],
) -> Result<Vec<u8>, String> {
    if frame.len() < 20 {
        return Err("ZENC frame truncated (< 20 bytes)".into());
    }
    let len = u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
    if len > MAX_ZENC_FRAME_BYTES || frame.len() != 4 + len + 16 {
        return Err("Invalid ZENC frame length".into());
    }
    let nonce = xor_seq_nonce(base_iv, seq);
    let aad = seq.to_be_bytes();
    let tag: [u8; 16] = frame[4 + len..].try_into().unwrap();
    aes256_gcm_decrypt(key, &nonce, &aad, &frame[4..4 + len], &tag)
}

/// Stateful AES-256-GCM bidirectional transport negotiated over ephemeral P-256 ECDH + HKDF-SHA256.
pub struct EncryptedSyncStream<S: Read + Write> {
    inner: S,
    tx_key: [u8; 32],
    rx_key: [u8; 32],
    tx_iv: [u8; 12],
    rx_iv: [u8; 12],
    tx_seq: u64,
    rx_seq: u64,
    rx_buf: Vec<u8>,
    rx_pos: usize,
    tx_buf: Vec<u8>,
}

impl<S: Read + Write> EncryptedSyncStream<S> {
    pub fn client_handshake(mut inner: S) -> Result<Self, String> {
        let client_kp = EphemeralP256Keypair::generate();
        let mut client_nonce = [0u8; 16];
        fill_random_bytes(&mut client_nonce);

        let mut hello = [0u8; 5 + 65 + 16];
        hello[0..4].copy_from_slice(&ZENC_MAGIC);
        hello[4] = ZENC_VERSION;
        hello[5..70].copy_from_slice(&client_kp.public_sec1);
        hello[70..86].copy_from_slice(&client_nonce);
        inner
            .write_all(&hello)
            .and_then(|_| inner.flush())
            .map_err(|e| format!("ZENC client hello write failed: {e}"))?;

        let mut resp = [0u8; 5 + 65 + 16 + 16];
        inner
            .read_exact(&mut resp)
            .map_err(|e| format!("ZENC server hello read failed: {e}"))?;
        if resp[0..4] != ZENC_MAGIC || resp[4] != ZENC_VERSION {
            return Err("Invalid ZENC server hello header".into());
        }
        let server_pub: [u8; 65] = resp[5..70].try_into().unwrap();
        let server_nonce: [u8; 16] = resp[70..86].try_into().unwrap();
        let server_tag: [u8; 16] = resp[86..102].try_into().unwrap();

        let shared_x = client_kp.ecdh_shared_secret(&server_pub)?;
        let keys = derive_session_keys(
            &shared_x,
            &client_kp.public_sec1,
            &client_nonce,
            &server_pub,
            &server_nonce,
            true,
        );
        let mut diff = 0u8;
        for (expected, actual) in keys.server_finished[..16].iter().zip(server_tag.iter()) {
            diff |= expected ^ actual;
        }
        if diff != 0 {
            return Err("ZENC server finished verification failed".into());
        }

        Ok(Self {
            inner,
            tx_key: keys.tx_key,
            rx_key: keys.rx_key,
            tx_iv: keys.tx_iv,
            rx_iv: keys.rx_iv,
            tx_seq: 0,
            rx_seq: 0,
            rx_buf: Vec::new(),
            rx_pos: 0,
            tx_buf: Vec::new(),
        })
    }

    pub fn server_handshake(mut inner: S) -> Result<Self, String> {
        let mut hello = [0u8; 5 + 65 + 16];
        inner
            .read_exact(&mut hello)
            .map_err(|e| format!("ZENC client hello read failed: {e}"))?;
        if hello[0..4] != ZENC_MAGIC || hello[4] != ZENC_VERSION {
            return Err("Invalid ZENC client hello header".into());
        }
        let client_pub: [u8; 65] = hello[5..70].try_into().unwrap();
        let client_nonce: [u8; 16] = hello[70..86].try_into().unwrap();

        let server_kp = EphemeralP256Keypair::generate();
        let mut server_nonce = [0u8; 16];
        fill_random_bytes(&mut server_nonce);

        let shared_x = server_kp.ecdh_shared_secret(&client_pub)?;
        let keys = derive_session_keys(
            &shared_x,
            &client_pub,
            &client_nonce,
            &server_kp.public_sec1,
            &server_nonce,
            false,
        );

        let mut resp = [0u8; 5 + 65 + 16 + 16];
        resp[0..4].copy_from_slice(&ZENC_MAGIC);
        resp[4] = ZENC_VERSION;
        resp[5..70].copy_from_slice(&server_kp.public_sec1);
        resp[70..86].copy_from_slice(&server_nonce);
        resp[86..102].copy_from_slice(&keys.server_finished);
        inner
            .write_all(&resp)
            .and_then(|_| inner.flush())
            .map_err(|e| format!("ZENC server hello write failed: {e}"))?;

        Ok(Self {
            inner,
            tx_key: keys.tx_key,
            rx_key: keys.rx_key,
            tx_iv: keys.tx_iv,
            rx_iv: keys.rx_iv,
            tx_seq: 0,
            rx_seq: 0,
            rx_buf: Vec::new(),
            rx_pos: 0,
            tx_buf: Vec::new(),
        })
    }

    fn flush_tx(&mut self) -> io::Result<()> {
        if self.tx_buf.is_empty() {
            return Ok(());
        }
        let mut offset = 0usize;
        while offset < self.tx_buf.len() {
            let end = (offset + MAX_ZENC_FRAME_BYTES).min(self.tx_buf.len());
            let frame = encode_zenc_frame(
                &self.tx_key,
                &self.tx_iv,
                self.tx_seq,
                &self.tx_buf[offset..end],
            );
            self.tx_seq = self.tx_seq.wrapping_add(1);
            self.inner.write_all(&frame)?;
            offset = end;
        }
        self.tx_buf.clear();
        self.inner.flush()
    }

    fn refill_rx(&mut self) -> io::Result<bool> {
        let mut len_buf = [0u8; 4];
        match self.inner.read_exact(&mut len_buf) {
            Ok(()) => {}
            Err(e) if e.kind() == io::ErrorKind::UnexpectedEof => return Ok(false),
            Err(e) => return Err(e),
        }
        let ct_len = u32::from_be_bytes(len_buf) as usize;
        if ct_len > MAX_ZENC_FRAME_BYTES {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "ZENC frame length exceeds 1 MiB budget",
            ));
        }
        let mut rest = vec![0u8; 4 + ct_len + 16];
        rest[0..4].copy_from_slice(&len_buf);
        self.inner.read_exact(&mut rest[4..])?;
        let pt = decode_zenc_frame(&self.rx_key, &self.rx_iv, self.rx_seq, &rest)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        self.rx_seq = self.rx_seq.wrapping_add(1);
        self.rx_buf = pt;
        self.rx_pos = 0;
        Ok(true)
    }
}

impl<S: Read + Write> Read for EncryptedSyncStream<S> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if buf.is_empty() {
            return Ok(0);
        }
        while self.rx_pos >= self.rx_buf.len() {
            if !self.refill_rx()? {
                return Ok(0);
            }
        }
        let avail = self.rx_buf.len() - self.rx_pos;
        let take = avail.min(buf.len());
        buf[..take].copy_from_slice(&self.rx_buf[self.rx_pos..self.rx_pos + take]);
        self.rx_pos += take;
        Ok(take)
    }
}

impl<S: Read + Write> Write for EncryptedSyncStream<S> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.tx_buf.extend_from_slice(buf);
        if self.tx_buf.len() >= 16 * 1024 {
            self.flush_tx()?;
        }
        Ok(buf.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        self.flush_tx()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn p256_ecdh_hkdf_and_zenc_frame_tamper_detection() {
        let alice = EphemeralP256Keypair::generate();
        let bob = EphemeralP256Keypair::generate();
        let s1 = alice.ecdh_shared_secret(&bob.public_sec1).unwrap();
        let s2 = bob.ecdh_shared_secret(&alice.public_sec1).unwrap();
        assert_eq!(s1, s2);

        let keys = derive_session_keys(
            &s1,
            &alice.public_sec1,
            &[1; 16],
            &bob.public_sec1,
            &[2; 16],
            true,
        );
        let mut frame = encode_zenc_frame(&keys.tx_key, &keys.tx_iv, 0, b"hello collab");
        assert_eq!(
            decode_zenc_frame(&keys.tx_key, &keys.tx_iv, 0, &frame).unwrap(),
            b"hello collab"
        );
        frame[8] ^= 0x01;
        assert!(decode_zenc_frame(&keys.tx_key, &keys.tx_iv, 0, &frame).is_err());
    }
}
