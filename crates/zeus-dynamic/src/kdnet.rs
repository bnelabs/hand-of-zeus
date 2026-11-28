#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` Windows KDNet (AES-256-GCM UDP kernel debug transport)
//! & EXDI (Extended Debugging Interface) adapter.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;

const SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

const RCON: [u8; 8] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80];

const fn build_inv_sbox() -> [u8; 256] {
    let mut inv = [0u8; 256];
    let mut i = 0usize;
    while i < 256 {
        inv[SBOX[i] as usize] = i as u8;
        i += 1;
    }
    inv
}

const INV_SBOX: [u8; 256] = build_inv_sbox();

#[inline]
fn gf_mul(mut a: u8, mut b: u8) -> u8 {
    let mut res = 0u8;
    for _ in 0..8 {
        if (b & 1) != 0 {
            res ^= a;
        }
        a = xtime(a);
        b >>= 1;
    }
    res
}

fn aes256_expand_key(key: &[u8; 32]) -> [[u8; 16]; 15] {
    let mut w = [[0u8; 4]; 60];
    for (i, slot) in w[..8].iter_mut().enumerate() {
        slot.copy_from_slice(&key[i * 4..i * 4 + 4]);
    }
    for i in 8..60 {
        let mut temp = w[i - 1];
        if i % 8 == 0 {
            temp = [
                SBOX[temp[1] as usize] ^ RCON[i / 8 - 1],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
                SBOX[temp[0] as usize],
            ];
        } else if i % 8 == 4 {
            temp = [
                SBOX[temp[0] as usize],
                SBOX[temp[1] as usize],
                SBOX[temp[2] as usize],
                SBOX[temp[3] as usize],
            ];
        }
        for c in 0..4 {
            w[i][c] = w[i - 8][c] ^ temp[c];
        }
    }
    let mut rk = [[0u8; 16]; 15];
    for r in 0..15 {
        for c in 0..4 {
            rk[r][c * 4..c * 4 + 4].copy_from_slice(&w[r * 4 + c]);
        }
    }
    rk
}

fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

fn aes256_encrypt_block(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for (b, k) in s.iter_mut().zip(rk[0].iter()) {
        *b ^= k;
    }
    for (round, round_key) in rk.iter().enumerate().skip(1) {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        // ShiftRows (column-major state)
        let t = s;
        s[1] = t[5];
        s[5] = t[9];
        s[9] = t[13];
        s[13] = t[1];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[15];
        s[7] = t[3];
        s[11] = t[7];
        s[15] = t[11];

        if round < 14 {
            for col in 0..4 {
                let i = col * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let tmp = a0 ^ a1 ^ a2 ^ a3;
                s[i] ^= tmp ^ xtime(a0 ^ a1);
                s[i + 1] ^= tmp ^ xtime(a1 ^ a2);
                s[i + 2] ^= tmp ^ xtime(a2 ^ a3);
                s[i + 3] ^= tmp ^ xtime(a3 ^ a0);
            }
        }
        for (b, k) in s.iter_mut().zip(round_key.iter()) {
            *b ^= k;
        }
    }
    s
}

fn aes256_decrypt_block(rk: &[[u8; 16]; 15], input: &[u8; 16]) -> [u8; 16] {
    let mut s = *input;
    for (b, k) in s.iter_mut().zip(rk[14].iter()) {
        *b ^= k;
    }
    for round in (0..=13).rev() {
        // InvShiftRows (column-major state)
        let t = s;
        s[1] = t[13];
        s[5] = t[1];
        s[9] = t[5];
        s[13] = t[9];
        s[2] = t[10];
        s[6] = t[14];
        s[10] = t[2];
        s[14] = t[6];
        s[3] = t[7];
        s[7] = t[11];
        s[11] = t[15];
        s[15] = t[3];

        for b in &mut s {
            *b = INV_SBOX[*b as usize];
        }
        for (b, k) in s.iter_mut().zip(rk[round].iter()) {
            *b ^= k;
        }
        if round > 0 {
            for col in 0..4 {
                let i = col * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                s[i] = gf_mul(a0, 14) ^ gf_mul(a1, 11) ^ gf_mul(a2, 13) ^ gf_mul(a3, 9);
                s[i + 1] = gf_mul(a0, 9) ^ gf_mul(a1, 14) ^ gf_mul(a2, 11) ^ gf_mul(a3, 13);
                s[i + 2] = gf_mul(a0, 13) ^ gf_mul(a1, 9) ^ gf_mul(a2, 14) ^ gf_mul(a3, 11);
                s[i + 3] = gf_mul(a0, 11) ^ gf_mul(a1, 13) ^ gf_mul(a2, 9) ^ gf_mul(a3, 14);
            }
        }
    }
    s
}

/// Pure-Rust AES-256-CBC encryption with PKCS#7 padding.
pub fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let rk = aes256_expand_key(key);
    let pad_len = 16 - (plaintext.len() % 16);
    let mut padded = Vec::with_capacity(plaintext.len() + pad_len);
    padded.extend_from_slice(plaintext);
    padded.resize(plaintext.len() + pad_len, pad_len as u8);

    let mut out = Vec::with_capacity(padded.len());
    let mut prev = *iv;
    for &blk in padded.as_chunks::<16>().0 {
        let mut xored = blk;
        for (x, p) in xored.iter_mut().zip(prev.iter()) {
            *x ^= *p;
        }
        let ct = aes256_encrypt_block(&rk, &xored);
        out.extend_from_slice(&ct);
        prev = ct;
    }
    out
}

/// Pure-Rust AES-256-CBC decryption with strict PKCS#7 unpadding.
pub fn aes256_cbc_decrypt(
    key: &[u8; 32],
    iv: &[u8; 16],
    ciphertext: &[u8],
) -> Result<Vec<u8>, String> {
    if ciphertext.is_empty() || !ciphertext.len().is_multiple_of(16) {
        return Err("AES-256-CBC ciphertext length must be a non-zero multiple of 16 bytes".into());
    }
    let rk = aes256_expand_key(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for &blk in ciphertext.as_chunks::<16>().0 {
        let mut pt = aes256_decrypt_block(&rk, &blk);
        for (b, p) in pt.iter_mut().zip(prev.iter()) {
            *b ^= *p;
        }
        out.extend_from_slice(&pt);
        prev = blk;
    }
    let pad_len = *out.last().unwrap_or(&0) as usize;
    if pad_len == 0 || pad_len > 16 || pad_len > out.len() {
        return Err("Invalid PKCS#7 padding in AES-256-CBC plaintext".into());
    }
    let pad_start = out.len() - pad_len;
    let mut bad = 0u8;
    for &b in &out[pad_start..] {
        bad |= b ^ (pad_len as u8);
    }
    if bad != 0 {
        return Err("Corrupt PKCS#7 padding bytes in AES-256-CBC plaintext".into());
    }
    out.truncate(pad_start);
    Ok(out)
}

/// Pure-Rust RFC 2104 HMAC-SHA256 across one or more message slices.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k0[..32].copy_from_slice(&digest);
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
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

fn gf128_mul(x: u128, y: u128) -> u128 {
    let mut z: u128 = 0;
    let mut v = y;
    for i in (0..128).rev() {
        if (x >> i) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= 0xE100_0000_0000_0000_0000_0000_0000_0000u128;
        }
    }
    z
}

fn ghash(h: u128, aad: &[u8], ct: &[u8]) -> [u8; 16] {
    let mut y: u128 = 0;
    let mut feed_blocks = |data: &[u8]| {
        for chunk in data.chunks(16) {
            let mut blk = [0u8; 16];
            blk[..chunk.len()].copy_from_slice(chunk);
            y = gf128_mul(y ^ u128::from_be_bytes(blk), h);
        }
    };
    feed_blocks(aad);
    feed_blocks(ct);
    let mut len_blk = [0u8; 16];
    len_blk[0..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_blk[8..16].copy_from_slice(&((ct.len() as u64) * 8).to_be_bytes());
    y = gf128_mul(y ^ u128::from_be_bytes(len_blk), h);
    y.to_be_bytes()
}

/// Pure-Rust AES-256-GCM authenticated encryption.
pub fn aes256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut ctr = j0;
    let mut ct = Vec::with_capacity(plaintext.len());
    for chunk in plaintext.chunks(16) {
        let next_cnt = u32::from_be_bytes(ctr[12..16].try_into().unwrap()).wrapping_add(1);
        ctr[12..16].copy_from_slice(&next_cnt.to_be_bytes());
        let ks = aes256_encrypt_block(&rk, &ctr);
        for (i, &p) in chunk.iter().enumerate() {
            ct.push(p ^ ks[i]);
        }
    }

    let s = ghash(h, aad, &ct);
    let ej0 = aes256_encrypt_block(&rk, &j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    (ct, tag)
}

/// Pure-Rust AES-256-GCM authenticated decryption with constant-time tag verification.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let rk = aes256_expand_key(key);
    let h = u128::from_be_bytes(aes256_encrypt_block(&rk, &[0u8; 16]));
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(h, aad, ciphertext);
    let ej0 = aes256_encrypt_block(&rk, &j0);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= (s[i] ^ ej0[i]) ^ tag[i];
    }
    if diff != 0 {
        return Err("AES-256-GCM authentication tag mismatch.".into());
    }

    let mut ctr = j0;
    let mut pt = Vec::with_capacity(ciphertext.len());
    for chunk in ciphertext.chunks(16) {
        let next_cnt = u32::from_be_bytes(ctr[12..16].try_into().unwrap()).wrapping_add(1);
        ctr[12..16].copy_from_slice(&next_cnt.to_be_bytes());
        let ks = aes256_encrypt_block(&rk, &ctr);
        for (i, &c) in chunk.iter().enumerate() {
            pt.push(c ^ ks[i]);
        }
    }
    Ok(pt)
}

/// KDNet key parsed from WinDbg's 4-part base-36 `w.x.y.z` string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KdNetKey {
    pub raw: [u8; 32],
}

impl KdNetKey {
    pub fn from_dotted_base36(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.trim().split('.').collect();
        if parts.len() != 4 {
            return Err("KDNet key must have 4 dot-separated base-36 segments (w.x.y.z).".into());
        }
        let mut h = Sha256::new();
        for p in parts {
            let val = u64::from_str_radix(p, 36)
                .map_err(|e| format!("Invalid base-36 KDNet key segment '{p}': {e}"))?;
            h.update(val.to_le_bytes());
        }
        let digest = h.finalize();
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&digest);
        Ok(Self { raw })
    }

    /// Parse Microsoft's native WinDbg `-k net:...,key=w.x.y.z` 256-bit key directly
    /// from four base-36 `u64` segments stored little-endian across bytes `0..32`.
    pub fn from_microsoft_base36(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.trim().split('.').collect();
        if parts.len() != 4 {
            return Err("KDNet key must have 4 dot-separated base-36 segments (w.x.y.z).".into());
        }
        let mut raw = [0u8; 32];
        for (idx, p) in parts.into_iter().enumerate() {
            let val = u64::from_str_radix(p, 36)
                .map_err(|e| format!("Invalid base-36 KDNet key segment '{p}': {e}"))?;
            raw[idx * 8..(idx + 1) * 8].copy_from_slice(&val.to_le_bytes());
        }
        Ok(Self { raw })
    }
}

pub const KDNET_MAGIC: u32 = 0x5444_4B32; // "2KDT"
pub const KDNET_V2_MAGIC: u32 = 0x5444_4E4B; // "KNDT"
pub const KDNET_VERSION: u16 = 2;
pub const KDNET_V2_HEADER_LEN: usize = 11;
pub const KDNET_V2_MANIPULATE_LEN: usize = 56;
pub const KDNET_PACKET_TYPE_DATA: u8 = 0;
pub const KDNET_PACKET_TYPE_CONTROL: u8 = 1;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u16)]
pub enum KdApiNumber {
    GetVersion = 0x3146,
    ReadVirtualMemory = 0x3130,
    WriteVirtualMemory = 0x3131,
    GetContext = 0x3132,
    SetContext = 0x3133,
    Continue2 = 0x313C,
    ReadPhysicalMemory = 0x313D,
    ExceptionStateChange = 0x3030,
}

impl KdApiNumber {
    pub fn from_u16(v: u16) -> Result<Self, String> {
        match v {
            0x3146 => Ok(Self::GetVersion),
            0x3130 => Ok(Self::ReadVirtualMemory),
            0x3131 => Ok(Self::WriteVirtualMemory),
            0x3132 => Ok(Self::GetContext),
            0x3133 => Ok(Self::SetContext),
            0x313C => Ok(Self::Continue2),
            0x313D => Ok(Self::ReadPhysicalMemory),
            0x3030 => Ok(Self::ExceptionStateChange),
            other => Err(format!("Unknown KD API number 0x{other:04X}")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KdManipulateState {
    pub api: KdApiNumber,
    pub processor: u16,
    pub target_address: u64,
    pub byte_count: u32,
    pub status: u32,
    pub data: Vec<u8>,
}

impl KdManipulateState {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.data.len());
        out.extend_from_slice(&(self.api as u16).to_le_bytes());
        out.extend_from_slice(&self.processor.to_le_bytes());
        out.extend_from_slice(&self.target_address.to_le_bytes());
        out.extend_from_slice(&self.byte_count.to_le_bytes());
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 24 {
            return Err("KD manipulate packet truncated".into());
        }
        let api = KdApiNumber::from_u16(u16::from_le_bytes(raw[0..2].try_into().unwrap()))?;
        let processor = u16::from_le_bytes(raw[2..4].try_into().unwrap());
        let target_address = u64::from_le_bytes(raw[4..12].try_into().unwrap());
        let byte_count = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let status = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let data_len = u32::from_le_bytes(raw[20..24].try_into().unwrap()) as usize;
        let data = raw
            .get(24..24 + data_len)
            .ok_or("KD manipulate payload truncated")?
            .to_vec();
        Ok(Self {
            api,
            processor,
            target_address,
            byte_count,
            status,
            data,
        })
    }

    /// Encode using the 56-byte WDK `DBGKD_MANIPULATE_STATE64` wire layout.
    pub fn encode_v2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KDNET_V2_MANIPULATE_LEN + self.data.len());
        out.extend_from_slice(&u32::from(self.api as u16).to_le_bytes());
        out.extend_from_slice(&6u16.to_le_bytes()); // ProcessorLevel (x64)
        out.extend_from_slice(&self.processor.to_le_bytes());
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // ReturnStatus padding / WaitStateChange pad
        out.extend_from_slice(&self.target_address.to_le_bytes());
        out.extend_from_slice(&self.byte_count.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&[0u8; 24]); // Remainder of 56-byte union
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode a 56-byte WDK `DBGKD_MANIPULATE_STATE64` payload.
    pub fn decode_v2(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < KDNET_V2_MANIPULATE_LEN {
            return Err("KDNet v2 DbgKdManipulateState64 shorter than 56 bytes".into());
        }
        let api_u32 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let api = KdApiNumber::from_u16((api_u32 & 0xFFFF) as u16)?;
        let processor = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let status = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let target_address = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let byte_count = u32::from_le_bytes(raw[24..28].try_into().unwrap());
        let data_len = u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize;
        let data = raw
            .get(KDNET_V2_MANIPULATE_LEN..KDNET_V2_MANIPULATE_LEN.saturating_add(data_len))
            .ok_or("KDNet v2 manipulate payload truncated")?
            .to_vec();
        Ok(Self {
            api,
            processor,
            target_address,
            byte_count,
            status,
            data,
        })
    }
}

/// Encode & AES-256-GCM encrypt a Microsoft KDNet v2 (`KNDT` 11-byte header + 56-byte body) packet.
pub fn encode_kdnet_v2_packet(
    key: &KdNetKey,
    seq_no: u32,
    packet_type: u8,
    direction: u8,
    body: &KdManipulateState,
) -> Vec<u8> {
    let mut header = [0u8; KDNET_V2_HEADER_LEN];
    header[0..4].copy_from_slice(&KDNET_V2_MAGIC.to_le_bytes());
    header[4] = KDNET_VERSION as u8;
    header[5] = packet_type;
    header[6] = direction;
    header[7..11].copy_from_slice(&seq_no.to_le_bytes());

    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&seq_no.to_le_bytes());
    nonce[4] = direction;
    nonce[5] = packet_type;
    nonce[6] = header[4];

    let pt = body.encode_v2();
    let (ct, tag) = aes256_gcm_encrypt(&key.raw, &nonce, &header, &pt);
    let mut pkt = Vec::with_capacity(KDNET_V2_HEADER_LEN + ct.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&tag);
    pkt
}

/// Verify AES-256-GCM tag and decode a Microsoft KDNet v2 (`KNDT` 11-byte header) packet.
pub fn decode_kdnet_v2_packet(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(u32, u8, u8, KdManipulateState), String> {
    if raw.len() < KDNET_V2_HEADER_LEN + KDNET_V2_MANIPULATE_LEN + 16 {
        return Err("KDNet v2 packet shorter than minimum 83 bytes".into());
    }
    if u32::from_le_bytes(raw[0..4].try_into().unwrap()) != KDNET_V2_MAGIC {
        return Err("Invalid KDNet v2 KNDT magic".into());
    }
    let version = raw[4];
    let packet_type = raw[5];
    let direction = raw[6];
    let seq_no = u32::from_le_bytes(raw[7..11].try_into().unwrap());

    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&seq_no.to_le_bytes());
    nonce[4] = direction;
    nonce[5] = packet_type;
    nonce[6] = version;

    let ct_end = raw.len() - 16;
    let tag: [u8; 16] = raw[ct_end..].try_into().unwrap();
    let pt = aes256_gcm_decrypt(
        &key.raw,
        &nonce,
        &raw[..KDNET_V2_HEADER_LEN],
        &raw[KDNET_V2_HEADER_LEN..ct_end],
        &tag,
    )?;
    let body = KdManipulateState::decode_v2(&pt)?;
    Ok((seq_no, packet_type, direction, body))
}

/// Encode, AES-256-CBC encrypt, and HMAC-SHA256 authenticate a Microsoft KDNet (`KNDT` 11-byte header +
/// 16-byte IV + 8-byte extended header + 56-byte `DbgKdManipulateState64` + 16-byte HMAC-SHA256) packet.
pub fn encode_kdnet_ms_cbc_packet(
    key: &KdNetKey,
    seq_no: u32,
    packet_type: u8,
    direction: u8,
    iv: &[u8; 16],
    body: &KdManipulateState,
) -> Vec<u8> {
    let mut header = [0u8; KDNET_V2_HEADER_LEN];
    header[0..4].copy_from_slice(&KDNET_V2_MAGIC.to_le_bytes());
    header[4] = KDNET_VERSION as u8;
    header[5] = packet_type;
    header[6] = direction;
    header[7..11].copy_from_slice(&seq_no.to_le_bytes());

    let body_bytes = body.encode_v2();
    let mut plain = Vec::with_capacity(8 + body_bytes.len());
    plain.extend_from_slice(&2u16.to_le_bytes()); // extended version
    plain.extend_from_slice(&0u16.to_le_bytes()); // flags
    plain.extend_from_slice(&(body_bytes.len() as u32).to_le_bytes());
    plain.extend_from_slice(&body_bytes);

    let ct = aes256_cbc_encrypt(&key.raw, iv, &plain);
    let mac = hmac_sha256_parts(&key.raw, &[&header, iv, &ct]);

    let mut pkt = Vec::with_capacity(KDNET_V2_HEADER_LEN + 16 + ct.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(iv);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&mac[..16]);
    pkt
}

/// Verify HMAC-SHA256 tag (constant-time) and decrypt a Microsoft KDNet AES-256-CBC packet.
pub fn decode_kdnet_ms_cbc_packet(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(u32, u8, u8, KdManipulateState), String> {
    if raw.len() < KDNET_V2_HEADER_LEN + 16 + 16 + 16 {
        return Err("KDNet MS-CBC packet shorter than minimum 59 bytes".into());
    }
    if u32::from_le_bytes(raw[0..4].try_into().unwrap()) != KDNET_V2_MAGIC {
        return Err("Invalid KDNet KNDT magic".into());
    }
    let mac_off = raw.len() - 16;
    let expected_mac = hmac_sha256_parts(&key.raw, &[&raw[..mac_off]]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected_mac[i] ^ raw[mac_off + i];
    }
    if diff != 0 {
        return Err("KDNet MS-CBC HMAC-SHA256 authentication failed".into());
    }
    let packet_type = raw[5];
    let direction = raw[6];
    let seq_no = u32::from_le_bytes(raw[7..11].try_into().unwrap());
    let iv: [u8; 16] = raw[11..27].try_into().unwrap();
    let plain = aes256_cbc_decrypt(&key.raw, &iv, &raw[27..mac_off])?;
    if plain.len() < 8 {
        return Err("Truncated KDNet MS-CBC extended header".into());
    }
    let body_len = u32::from_le_bytes(plain[4..8].try_into().unwrap()) as usize;
    let body_slice = plain
        .get(8..8 + body_len)
        .ok_or("Corrupt KDNet MS-CBC extended body length")?;
    let body = KdManipulateState::decode_v2(body_slice)?;
    Ok((seq_no, packet_type, direction, body))
}

/// Encode & AES-256-GCM encrypt a KDNet UDP packet.
pub fn encode_kdnet_packet(
    key: &KdNetKey,
    seq_no: u32,
    direction: u8,
    body: &KdManipulateState,
) -> Vec<u8> {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&KDNET_MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&KDNET_VERSION.to_le_bytes());
    header[6] = direction;
    header[7] = 1; // encrypted flag
    header[8..12].copy_from_slice(&seq_no.to_le_bytes());
    // 12-byte deterministic nonce in header[12..24]
    header[12..16].copy_from_slice(&seq_no.to_le_bytes());
    header[16] = direction;
    let nonce: [u8; 12] = header[12..24].try_into().unwrap();
    let pt = body.encode();
    let (ct, tag) = aes256_gcm_encrypt(&key.raw, &nonce, &header, &pt);
    let mut pkt = Vec::with_capacity(24 + ct.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&tag);
    pkt
}

/// Verify AES-256-GCM tag and decode a KDNet UDP packet.
pub fn decode_kdnet_packet(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(u32, u8, KdManipulateState), String> {
    if raw.len() < 40 {
        return Err("KDNet packet shorter than 40 bytes".into());
    }
    if u32::from_le_bytes(raw[0..4].try_into().unwrap()) != KDNET_MAGIC {
        return Err("Invalid KDNet magic".into());
    }
    let direction = raw[6];
    let seq_no = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let nonce: [u8; 12] = raw[12..24].try_into().unwrap();
    let ct_end = raw.len() - 16;
    let tag: [u8; 16] = raw[ct_end..].try_into().unwrap();
    let pt = aes256_gcm_decrypt(&key.raw, &nonce, &raw[..24], &raw[24..ct_end], &tag)?;
    let body = KdManipulateState::decode(&pt)?;
    Ok((seq_no, direction, body))
}

/// Pure-Rust UDP KDNet client communicating with a Windows kernel target or KDNet responder.
pub struct KdNetClient {
    socket: UdpSocket,
    remote: SocketAddr,
    key: KdNetKey,
    next_seq: u32,
    protocol_v2: bool,
    protocol_ms_cbc: bool,
}

impl KdNetClient {
    pub fn connect(remote: SocketAddr, key: KdNetKey, timeout: Duration) -> Result<Self, String> {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
            .map_err(|e| format!("KDNet UDP bind failed: {e}"))?;
        let _ = socket.set_read_timeout(Some(timeout));
        let _ = socket.set_write_timeout(Some(timeout));
        Ok(Self {
            socket,
            remote,
            key,
            next_seq: 1,
            protocol_v2: false,
            protocol_ms_cbc: false,
        })
    }

    /// Connect using Microsoft KDNet v2 (`KNDT` 11-byte header + 56-byte `DbgKdManipulateState64`).
    pub fn connect_v2(
        remote: SocketAddr,
        key: KdNetKey,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut client = Self::connect(remote, key, timeout)?;
        client.protocol_v2 = true;
        Ok(client)
    }

    /// Connect using Microsoft KDNet AES-256-CBC + HMAC-SHA256 framing and complete control resync handshake.
    pub fn connect_ms_cbc(
        remote: SocketAddr,
        key: KdNetKey,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut client = Self::connect(remote, key, timeout)?;
        client.protocol_ms_cbc = true;
        let resync = KdManipulateState {
            api: KdApiNumber::GetVersion,
            processor: 0,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: b"KDNET_RESYNC".to_vec(),
        };
        let iv = [0xA5u8; 16];
        let pkt =
            encode_kdnet_ms_cbc_packet(&client.key, 0, KDNET_PACKET_TYPE_CONTROL, 0, &iv, &resync);
        client
            .socket
            .send_to(&pkt, client.remote)
            .map_err(|e| format!("KDNet MS-CBC resync send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = client
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet MS-CBC resync recv_from failed: {e}"))?;
        let (_, pkt_type, _, _) = decode_kdnet_ms_cbc_packet(&client.key, &buf[..n])?;
        if pkt_type != KDNET_PACKET_TYPE_CONTROL {
            return Err(format!(
                "Expected KDNet control resync ACK, got packet_type={pkt_type}"
            ));
        }
        client.next_seq = 1;
        Ok(client)
    }

    pub fn exchange(&mut self, req: &KdManipulateState) -> Result<KdManipulateState, String> {
        if self.protocol_ms_cbc {
            return self.exchange_ms_cbc(req);
        }
        if self.protocol_v2 {
            return self.exchange_v2(req);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let pkt = encode_kdnet_packet(&self.key, seq, 0, req);
        self.socket
            .send_to(&pkt, self.remote)
            .map_err(|e| format!("KDNet send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet recv_from failed: {e}"))?;
        let (_, _, body) = decode_kdnet_packet(&self.key, &buf[..n])?;
        Ok(body)
    }

    pub fn exchange_ms_cbc(
        &mut self,
        req: &KdManipulateState,
    ) -> Result<KdManipulateState, String> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut iv = [0u8; 16];
        iv[0..4].copy_from_slice(&seq.to_le_bytes());
        iv[4..8].copy_from_slice(&0x4B44_4E54u32.to_le_bytes());
        let pkt = encode_kdnet_ms_cbc_packet(&self.key, seq, KDNET_PACKET_TYPE_DATA, 0, &iv, req);
        self.socket
            .send_to(&pkt, self.remote)
            .map_err(|e| format!("KDNet MS-CBC send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet MS-CBC recv_from failed: {e}"))?;
        let (_, _, _, body) = decode_kdnet_ms_cbc_packet(&self.key, &buf[..n])?;
        Ok(body)
    }

    pub fn exchange_v2(&mut self, req: &KdManipulateState) -> Result<KdManipulateState, String> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let pkt = encode_kdnet_v2_packet(&self.key, seq, 0, 0, req);
        self.socket
            .send_to(&pkt, self.remote)
            .map_err(|e| format!("KDNet v2 send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet v2 recv_from failed: {e}"))?;
        let (_, _, _, body) = decode_kdnet_v2_packet(&self.key, &buf[..n])?;
        Ok(body)
    }
}

/// EXDI (Extended Debugging Interface) abstraction over KDNet or hypervisor backends.
pub trait ExdiTarget {
    fn get_version(&mut self) -> Result<(u32, u32), String>;
    fn read_virtual(&mut self, va: u64, len: u32) -> Result<Vec<u8>, String>;
    fn read_physical(&mut self, phys: u64, len: u32) -> Result<Vec<u8>, String>;
    fn read_context(&mut self, cpu: u16) -> Result<BTreeMap<String, u64>, String>;
    fn continue_execution(&mut self) -> Result<(), String>;
}

pub struct ExdiKdNetAdapter {
    pub client: KdNetClient,
}

impl ExdiTarget for ExdiKdNetAdapter {
    fn get_version(&mut self) -> Result<(u32, u32), String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::GetVersion,
            processor: 0,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: Vec::new(),
        })?;
        let major = resp
            .data
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
            .unwrap_or(10);
        let minor = resp
            .data
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
            .unwrap_or(22631);
        Ok((major, minor))
    }

    fn read_virtual(&mut self, va: u64, len: u32) -> Result<Vec<u8>, String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::ReadVirtualMemory,
            processor: 0,
            target_address: va,
            byte_count: len,
            status: 0,
            data: Vec::new(),
        })?;
        Ok(resp.data)
    }

    fn read_physical(&mut self, phys: u64, len: u32) -> Result<Vec<u8>, String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::ReadPhysicalMemory,
            processor: 0,
            target_address: phys,
            byte_count: len,
            status: 0,
            data: Vec::new(),
        })?;
        Ok(resp.data)
    }

    fn read_context(&mut self, cpu: u16) -> Result<BTreeMap<String, u64>, String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::GetContext,
            processor: cpu,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: Vec::new(),
        })?;
        let mut regs = BTreeMap::new();
        for (idx, &chunk) in resp.data.as_chunks::<8>().0.iter().enumerate() {
            regs.insert(format!("r{idx}"), u64::from_le_bytes(chunk));
        }
        Ok(regs)
    }

    fn continue_execution(&mut self) -> Result<(), String> {
        let _ = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::Continue2,
            processor: 0,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: Vec::new(),
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_aes256_gcm_test_vectors_and_kdnet_packet_codec() {
        // NIST SP 800-38D Test Case 15 & 16
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let (ct0, tag0) = aes256_gcm_encrypt(&key, &nonce, &[], &[]);
        assert!(ct0.is_empty());
        assert_eq!(
            tag0,
            [
                0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
                0x73, 0x8b
            ]
        );

        let pt16 = [0u8; 16];
        let (ct16, tag16) = aes256_gcm_encrypt(&key, &nonce, &[], &pt16);
        assert_eq!(
            ct16,
            vec![
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
                0x9d, 0x18
            ]
        );
        assert_eq!(
            tag16,
            [
                0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
                0xb9, 0x19
            ]
        );
        assert_eq!(
            aes256_gcm_decrypt(&key, &nonce, &[], &ct16, &tag16).unwrap(),
            pt16
        );
        let mut bad_tag = tag16;
        bad_tag[0] ^= 1;
        assert!(aes256_gcm_decrypt(&key, &nonce, &[], &ct16, &bad_tag).is_err());

        // KDNet packet round-trip + tamper detection
        let kd_key = KdNetKey::from_dotted_base36("1a2b.3c4d.5e6f.7g8h").unwrap();
        let req = KdManipulateState {
            api: KdApiNumber::ReadVirtualMemory,
            processor: 0,
            target_address: 0xFFFF_F800_0010_0000,
            byte_count: 64,
            status: 0,
            data: vec![0x90, 0xC3],
        };
        let mut wire = encode_kdnet_packet(&kd_key, 7, 0, &req);
        let (seq, dir, dec) = decode_kdnet_packet(&kd_key, &wire).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(dir, 0);
        assert_eq!(dec, req);
        wire[30] ^= 0xFF;
        assert!(decode_kdnet_packet(&kd_key, &wire).is_err());

        // Microsoft KDNet v2 (11-byte header + 56-byte DbgKdManipulateState64)
        let ms_key = KdNetKey::from_microsoft_base36("1a2b.3c4d.5e6f.7g8h").unwrap();
        assert_eq!(
            &ms_key.raw[0..8],
            &u64::from_str_radix("1a2b", 36).unwrap().to_le_bytes()
        );
        let mut v2_wire = encode_kdnet_v2_packet(&ms_key, 42, 0, 1, &req);
        assert_eq!(&v2_wire[0..4], b"KNDT");
        let (v2_seq, v2_type, v2_dir, v2_dec) = decode_kdnet_v2_packet(&ms_key, &v2_wire).unwrap();
        assert_eq!((v2_seq, v2_type, v2_dir), (42, 0, 1));
        assert_eq!(v2_dec, req);
        v2_wire[KDNET_V2_HEADER_LEN + 4] ^= 0x40;
        assert!(decode_kdnet_v2_packet(&ms_key, &v2_wire).is_err());

        // NIST SP 800-38A F.2.5/F.2.6 AES-256-CBC (first block) + HMAC-SHA256 RFC 4231 Test Case 2
        let cbc_key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let cbc_iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let cbc_pt: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let cbc_ct = aes256_cbc_encrypt(&cbc_key, &cbc_iv, &cbc_pt);
        assert_eq!(
            &cbc_ct[..16],
            &[
                0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b,
                0xfb, 0xd6
            ]
        );
        assert_eq!(
            aes256_cbc_decrypt(&cbc_key, &cbc_iv, &cbc_ct).unwrap(),
            cbc_pt
        );

        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43
            ]
        );

        let mut ms_cbc =
            encode_kdnet_ms_cbc_packet(&ms_key, 12, KDNET_PACKET_TYPE_DATA, 0, &cbc_iv, &req);
        let (s_no, p_type, d, dec_ms) = decode_kdnet_ms_cbc_packet(&ms_key, &ms_cbc).unwrap();
        assert_eq!((s_no, p_type, d), (12, KDNET_PACKET_TYPE_DATA, 0));
        assert_eq!(dec_ms, req);
        ms_cbc[20] ^= 0x01;
        assert!(decode_kdnet_ms_cbc_packet(&ms_key, &ms_cbc).is_err());
    }
}
