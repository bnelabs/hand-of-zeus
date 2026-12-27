#![forbid(unsafe_code)]
//! Audited pure-Rust AES-128 / AES-256 block cipher, CBC, GCM, and CMAC primitives.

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

const RCON: [u8; 10] = [0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40, 0x80, 0x1b, 0x36];

#[inline]
fn xtime(x: u8) -> u8 {
    (x << 1) ^ (((x >> 7) & 1) * 0x1b)
}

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

#[inline]
fn sub_word(w: [u8; 4]) -> [u8; 4] {
    [
        SBOX[w[0] as usize],
        SBOX[w[1] as usize],
        SBOX[w[2] as usize],
        SBOX[w[3] as usize],
    ]
}

fn aes_expand_key(key: &[u8], rk: &mut [[u8; 16]]) {
    let nk = key.len() / 4;
    let total_words = rk.len() * 4;
    let mut words = vec![[0u8; 4]; total_words];
    for (i, w) in words.iter_mut().take(nk).enumerate() {
        *w = [key[4 * i], key[4 * i + 1], key[4 * i + 2], key[4 * i + 3]];
    }
    for i in nk..total_words {
        let mut temp = words[i - 1];
        if i % nk == 0 {
            temp = sub_word([temp[1], temp[2], temp[3], temp[0]]);
            temp[0] ^= RCON[i / nk - 1];
        } else if nk > 6 && i % nk == 4 {
            temp = sub_word(temp);
        }
        let prev = words[i - nk];
        words[i] = [
            prev[0] ^ temp[0],
            prev[1] ^ temp[1],
            prev[2] ^ temp[2],
            prev[3] ^ temp[3],
        ];
    }
    for (r, round_key) in rk.iter_mut().enumerate() {
        for c in 0..4 {
            round_key[4 * c..4 * c + 4].copy_from_slice(&words[4 * r + c]);
        }
    }
}

fn aes_encrypt_rounds(round_keys: &[[u8; 16]], rounds: usize, block: [u8; 16]) -> [u8; 16] {
    let mut s = block;
    for (b, k) in s.iter_mut().zip(round_keys[0].iter()) {
        *b ^= k;
    }
    for (round, rk) in round_keys.iter().enumerate().take(rounds + 1).skip(1) {
        for b in &mut s {
            *b = SBOX[*b as usize];
        }
        // ShiftRows (column-major state)
        let s1 = s[1];
        s[1] = s[5];
        s[5] = s[9];
        s[9] = s[13];
        s[13] = s1;
        s.swap(2, 10);
        s.swap(6, 14);
        let s15 = s[15];
        s[15] = s[11];
        s[11] = s[7];
        s[7] = s[3];
        s[3] = s15;

        if round < rounds {
            for c in 0..4 {
                let i = c * 4;
                let (a0, a1, a2, a3) = (s[i], s[i + 1], s[i + 2], s[i + 3]);
                let t = a0 ^ a1 ^ a2 ^ a3;
                s[i] = a0 ^ t ^ xtime(a0 ^ a1);
                s[i + 1] = a1 ^ t ^ xtime(a1 ^ a2);
                s[i + 2] = a2 ^ t ^ xtime(a2 ^ a3);
                s[i + 3] = a3 ^ t ^ xtime(a3 ^ a0);
            }
        }
        for (b, k) in s.iter_mut().zip(rk.iter()) {
            *b ^= k;
        }
    }
    s
}

fn aes_decrypt_rounds(round_keys: &[[u8; 16]], rounds: usize, block: [u8; 16]) -> [u8; 16] {
    let mut s = block;
    for (b, k) in s.iter_mut().zip(round_keys[rounds].iter()) {
        *b ^= k;
    }
    for round in (0..rounds).rev() {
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
        for (b, k) in s.iter_mut().zip(round_keys[round].iter()) {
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

#[derive(Clone)]
pub struct Aes128 {
    round_keys: [[u8; 16]; 11],
}

impl Aes128 {
    pub fn new(key: &[u8; 16]) -> Self {
        let mut round_keys = [[0u8; 16]; 11];
        aes_expand_key(key, &mut round_keys);
        Self { round_keys }
    }

    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        aes_encrypt_rounds(&self.round_keys, 10, block)
    }

    pub fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        aes_decrypt_rounds(&self.round_keys, 10, block)
    }
}

#[derive(Clone)]
pub struct Aes256 {
    round_keys: [[u8; 16]; 15],
}

impl Aes256 {
    pub fn new(key: &[u8; 32]) -> Self {
        let mut round_keys = [[0u8; 16]; 15];
        aes_expand_key(key, &mut round_keys);
        Self { round_keys }
    }

    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        aes_encrypt_rounds(&self.round_keys, 14, block)
    }

    pub fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        aes_decrypt_rounds(&self.round_keys, 14, block)
    }
}

#[derive(Clone)]
pub enum AesCipher {
    Aes128(Aes128),
    Aes256(Aes256),
}

impl AesCipher {
    pub fn from_slice(key: &[u8]) -> Result<Self, String> {
        if let Ok(k16) = <[u8; 16]>::try_from(key) {
            Ok(Self::Aes128(Aes128::new(&k16)))
        } else if let Ok(k32) = <[u8; 32]>::try_from(key) {
            Ok(Self::Aes256(Aes256::new(&k32)))
        } else {
            Err(format!(
                "Unsupported AES key length {} (expected 16 or 32).",
                key.len()
            ))
        }
    }

    pub fn encrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        match self {
            Self::Aes128(c) => c.encrypt_block(block),
            Self::Aes256(c) => c.encrypt_block(block),
        }
    }

    pub fn decrypt_block(&self, block: [u8; 16]) -> [u8; 16] {
        match self {
            Self::Aes128(c) => c.decrypt_block(block),
            Self::Aes256(c) => c.decrypt_block(block),
        }
    }
}

pub fn constant_time_eq(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Pure-Rust AES-256-CBC encryption with PKCS#7 padding.
pub fn aes256_cbc_encrypt(key: &[u8; 32], iv: &[u8; 16], plaintext: &[u8]) -> Vec<u8> {
    let cipher = Aes256::new(key);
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
        let ct = cipher.encrypt_block(xored);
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
    let cipher = Aes256::new(key);
    let mut out = Vec::with_capacity(ciphertext.len());
    let mut prev = *iv;
    for &blk in ciphertext.as_chunks::<16>().0 {
        let mut pt = cipher.decrypt_block(blk);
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

fn gf128_mul(x_bytes: [u8; 16], y_bytes: [u8; 16]) -> [u8; 16] {
    let x = u128::from_be_bytes(x_bytes);
    let mut v = u128::from_be_bytes(y_bytes);
    let mut z = 0u128;
    const R: u128 = 0xE1u128 << 120;
    for i in 0..128 {
        if (x >> (127 - i)) & 1 != 0 {
            z ^= v;
        }
        let lsb = v & 1;
        v >>= 1;
        if lsb != 0 {
            v ^= R;
        }
    }
    z.to_be_bytes()
}

fn ghash(h: [u8; 16], aad: &[u8], data: &[u8]) -> [u8; 16] {
    let mut y = [0u8; 16];
    let mut absorb = |slice: &[u8]| {
        for chunk in slice.chunks(16) {
            for (dst, &src) in y.iter_mut().zip(chunk.iter()) {
                *dst ^= src;
            }
            y = gf128_mul(y, h);
        }
    };
    absorb(aad);
    absorb(data);
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&((aad.len() as u64) * 8).to_be_bytes());
    len_block[8..].copy_from_slice(&((data.len() as u64) * 8).to_be_bytes());
    for (dst, &src) in y.iter_mut().zip(len_block.iter()) {
        *dst ^= src;
    }
    gf128_mul(y, h)
}

fn inc32(counter: &mut [u8; 16]) {
    let val = u32::from_be_bytes([counter[12], counter[13], counter[14], counter[15]]);
    counter[12..16].copy_from_slice(&val.wrapping_add(1).to_be_bytes());
}

fn gctr(cipher: &AesCipher, icb: [u8; 16], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    let mut cb = icb;
    for chunk in input.chunks(16) {
        let mask = cipher.encrypt_block(cb);
        for (&b, &m) in chunk.iter().zip(mask.iter()) {
            out.push(b ^ m);
        }
        inc32(&mut cb);
    }
    out
}

fn aes_gcm_seal_with_cipher(
    cipher: &AesCipher,
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    let h = cipher.encrypt_block([0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let mut icb = j0;
    inc32(&mut icb);
    let ct = gctr(cipher, icb, plaintext);
    let s = ghash(h, aad, &ct);
    let ej0 = cipher.encrypt_block(j0);
    let mut tag = [0u8; 16];
    for i in 0..16 {
        tag[i] = s[i] ^ ej0[i];
    }
    (ct, tag)
}

fn aes_gcm_open_with_cipher(
    cipher: &AesCipher,
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
    err_msg: &str,
) -> Result<Vec<u8>, String> {
    let h = cipher.encrypt_block([0u8; 16]);
    let mut j0 = [0u8; 16];
    j0[..12].copy_from_slice(nonce);
    j0[15] = 1;

    let s = ghash(h, aad, ciphertext);
    let expected = gctr(cipher, j0, &s);
    if !constant_time_eq(&expected, tag) {
        return Err(err_msg.to_owned());
    }
    let mut icb = j0;
    inc32(&mut icb);
    Ok(gctr(cipher, icb, ciphertext))
}

/// Pure-Rust AES-128-GCM authenticated encryption (NIST SP 800-38D).
pub fn aes128_gcm_encrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    aes_gcm_seal_with_cipher(&AesCipher::Aes128(Aes128::new(key)), nonce, aad, plaintext)
}

/// Pure-Rust AES-128-GCM authenticated decryption with constant-time tag verification.
pub fn aes128_gcm_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    aes_gcm_open_with_cipher(
        &AesCipher::Aes128(Aes128::new(key)),
        nonce,
        aad,
        ciphertext,
        tag,
        "AES-128-GCM authentication tag mismatch.",
    )
}

/// Pure-Rust AES-256-GCM authenticated encryption (NIST SP 800-38D).
pub fn aes256_gcm_encrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    plaintext: &[u8],
) -> (Vec<u8>, [u8; 16]) {
    aes_gcm_seal_with_cipher(&AesCipher::Aes256(Aes256::new(key)), nonce, aad, plaintext)
}

/// Pure-Rust AES-256-GCM authenticated decryption with constant-time tag verification.
pub fn aes256_gcm_decrypt(
    key: &[u8; 32],
    nonce: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8; 16],
) -> Result<Vec<u8>, String> {
    aes_gcm_open_with_cipher(
        &AesCipher::Aes256(Aes256::new(key)),
        nonce,
        aad,
        ciphertext,
        tag,
        "AES-256-GCM authentication tag mismatch.",
    )
}

/// Pure-Rust AES-128-GCM / AES-256-GCM authenticated decryption (NIST SP 800-38D).
pub fn aes_gcm_open(
    key: &[u8],
    nonce_12: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag_16: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let cipher = AesCipher::from_slice(key)?;
    aes_gcm_open_with_cipher(
        &cipher,
        nonce_12,
        aad,
        ciphertext,
        tag_16,
        "AES-GCM authentication tag mismatch.",
    )
}

fn cmac_double(input: [u8; 16]) -> [u8; 16] {
    let mut out = [0u8; 16];
    let mut carry = 0u8;
    for i in (0..16).rev() {
        let b = input[i];
        out[i] = (b << 1) | carry;
        carry = (b >> 7) & 1;
    }
    if input[0] & 0x80 != 0 {
        out[15] ^= 0x87;
    }
    out
}

/// Pure-Rust AES-128-CMAC (RFC 4493 / NIST SP 800-38B).
pub fn aes128_cmac(key: &[u8; 16], msg: &[u8]) -> [u8; 16] {
    let cipher = Aes128::new(key);
    let l = cipher.encrypt_block([0u8; 16]);
    let k1 = cmac_double(l);
    let k2 = cmac_double(k1);

    let n = if msg.is_empty() {
        1
    } else {
        msg.len().div_ceil(16)
    };
    let complete = !msg.is_empty() && msg.len().is_multiple_of(16);

    let mut last_block = [0u8; 16];
    let last_start = (n - 1) * 16;
    if complete {
        last_block.copy_from_slice(&msg[last_start..]);
        for i in 0..16 {
            last_block[i] ^= k1[i];
        }
    } else {
        let rem = &msg[last_start..];
        last_block[..rem.len()].copy_from_slice(rem);
        last_block[rem.len()] = 0x80;
        for i in 0..16 {
            last_block[i] ^= k2[i];
        }
    }

    let mut x = [0u8; 16];
    for block in msg[..last_start].as_chunks::<16>().0 {
        for i in 0..16 {
            x[i] ^= block[i];
        }
        x = cipher.encrypt_block(x);
    }
    for i in 0..16 {
        x[i] ^= last_block[i];
    }
    cipher.encrypt_block(x)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fips197_aes128_and_aes256_encrypt_decrypt() {
        let k128 = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let pt128 = [
            0x00, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88, 0x99, 0xaa, 0xbb, 0xcc, 0xdd,
            0xee, 0xff,
        ];
        let expected_ct128 = [
            0x69, 0xc4, 0xe0, 0xd8, 0x6a, 0x7b, 0x04, 0x30, 0xd8, 0xcd, 0xb7, 0x80, 0x70, 0xb4,
            0xc5, 0x5a,
        ];
        let c128 = Aes128::new(&k128);
        let ct128 = c128.encrypt_block(pt128);
        assert_eq!(ct128, expected_ct128);
        assert_eq!(c128.decrypt_block(ct128), pt128);

        let k256: [u8; 32] = core::array::from_fn(|i| i as u8);
        let expected_ct256 = [
            0x8e, 0xa2, 0xb7, 0xca, 0x51, 0x67, 0x45, 0xbf, 0xea, 0xfc, 0x49, 0x90, 0x4b, 0x49,
            0x60, 0x89,
        ];
        let c256 = Aes256::new(&k256);
        let ct256 = c256.encrypt_block(pt128);
        assert_eq!(ct256, expected_ct256);
        assert_eq!(c256.decrypt_block(ct256), pt128);
    }

    #[test]
    fn nist_aes_gcm_and_cbc_roundtrip() {
        // NIST SP 800-38D Test Case 13 (AES-256-GCM, empty AAD/PT)
        let key256 = [0u8; 32];
        let nonce = [0u8; 12];
        let (ct0, tag0) = aes256_gcm_encrypt(&key256, &nonce, &[], &[]);
        assert!(ct0.is_empty());
        assert_eq!(
            tag0,
            [
                0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
                0x73, 0x8b
            ]
        );
        assert!(aes256_gcm_decrypt(&key256, &nonce, &[], &ct0, &tag0).is_ok());

        // AES-128-GCM roundtrip & tag tamper check
        let key128 = [0x42u8; 16];
        let (ct128, tag128) = aes128_gcm_encrypt(&key128, &nonce, b"aad", b"hello hoz");
        assert_eq!(
            aes128_gcm_decrypt(&key128, &nonce, b"aad", &ct128, &tag128).unwrap(),
            b"hello hoz"
        );
        let mut bad_tag = tag128;
        bad_tag[0] ^= 1;
        assert!(aes128_gcm_decrypt(&key128, &nonce, b"aad", &ct128, &bad_tag).is_err());

        // AES-256-CBC roundtrip
        let iv = [0x11u8; 16];
        let cbc_ct = aes256_cbc_encrypt(&key256, &iv, b"kdnet-payload");
        assert_eq!(
            aes256_cbc_decrypt(&key256, &iv, &cbc_ct).unwrap(),
            b"kdnet-payload"
        );
    }

    #[test]
    fn rfc4493_aes128_cmac_vectors() {
        let key = [
            0x2b, 0x7e, 0x15, 0x16, 0x28, 0xae, 0xd2, 0xa6, 0xab, 0xf7, 0x15, 0x88, 0x09, 0xcf,
            0x4f, 0x3c,
        ];
        assert_eq!(
            aes128_cmac(&key, &[]),
            [
                0xbb, 0x1d, 0x69, 0x29, 0xe9, 0x59, 0x37, 0x28, 0x7f, 0xa3, 0x7d, 0x12, 0x9b, 0x75,
                0x67, 0x46
            ]
        );
        let m16 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        assert_eq!(
            aes128_cmac(&key, &m16),
            [
                0x07, 0x0a, 0x16, 0xb4, 0x6b, 0x4d, 0x41, 0x44, 0xf7, 0x9b, 0xdd, 0x9d, 0xd0, 0x4a,
                0x28, 0x7c
            ]
        );
        let m40 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11,
        ];
        assert_eq!(
            aes128_cmac(&key, &m40),
            [
                0xdf, 0xa6, 0x67, 0x47, 0xde, 0x9a, 0xe6, 0x30, 0x30, 0xca, 0x32, 0x61, 0x14, 0x97,
                0xc8, 0x27
            ]
        );
        let m64 = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a, 0xae, 0x2d, 0x8a, 0x57, 0x1e, 0x03, 0xac, 0x9c, 0x9e, 0xb7, 0x6f, 0xac,
            0x45, 0xaf, 0x8e, 0x51, 0x30, 0xc8, 0x1c, 0x46, 0xa3, 0x5c, 0xe4, 0x11, 0xe5, 0xfb,
            0xc1, 0x19, 0x1a, 0x0a, 0x52, 0xef, 0xf6, 0x9f, 0x24, 0x45, 0xdf, 0x4f, 0x9b, 0x17,
            0xad, 0x2b, 0x41, 0x7b, 0xe6, 0x6c, 0x37, 0x10,
        ];
        assert_eq!(
            aes128_cmac(&key, &m64),
            [
                0x51, 0xf0, 0xbe, 0xbf, 0x7e, 0x3b, 0x9d, 0x92, 0xfc, 0x49, 0x74, 0x17, 0x79, 0x36,
                0x3c, 0xfe
            ]
        );
    }
}
