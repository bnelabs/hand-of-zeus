#![forbid(unsafe_code)]

pub use zeus_core::aes::{Aes128, Aes256, AesCipher, aes_gcm_open, aes128_cmac, constant_time_eq};
use zeus_core::{hmac_sha256, hmac_sha384};

#[inline]
fn quarter_round(s: &mut [u32; 16], a: usize, b: usize, c: usize, d: usize) {
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(16);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(12);
    s[a] = s[a].wrapping_add(s[b]);
    s[d] ^= s[a];
    s[d] = s[d].rotate_left(8);
    s[c] = s[c].wrapping_add(s[d]);
    s[b] ^= s[c];
    s[b] = s[b].rotate_left(7);
}

fn chacha20_block(key: &[u8; 32], counter: u32, nonce: &[u8; 12]) -> [u8; 64] {
    let mut state = [0u32; 16];
    state[0] = 0x6170_7865;
    state[1] = 0x3320_646e;
    state[2] = 0x7962_2d32;
    state[3] = 0x6b20_6574;
    for i in 0..8 {
        state[4 + i] = u32::from_le_bytes(key[4 * i..4 * i + 4].try_into().unwrap());
    }
    state[12] = counter;
    for i in 0..3 {
        state[13 + i] = u32::from_le_bytes(nonce[4 * i..4 * i + 4].try_into().unwrap());
    }
    let mut working = state;
    for _ in 0..10 {
        quarter_round(&mut working, 0, 4, 8, 12);
        quarter_round(&mut working, 1, 5, 9, 13);
        quarter_round(&mut working, 2, 6, 10, 14);
        quarter_round(&mut working, 3, 7, 11, 15);
        quarter_round(&mut working, 0, 5, 10, 15);
        quarter_round(&mut working, 1, 6, 11, 12);
        quarter_round(&mut working, 2, 7, 8, 13);
        quarter_round(&mut working, 3, 4, 9, 14);
    }
    let mut out = [0u8; 64];
    for i in 0..16 {
        let word = working[i].wrapping_add(state[i]).to_le_bytes();
        out[4 * i..4 * i + 4].copy_from_slice(&word);
    }
    out
}

fn chacha20_xor(key: &[u8; 32], initial_counter: u32, nonce: &[u8; 12], input: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(input.len());
    for (idx, chunk) in input.chunks(64).enumerate() {
        let block = chacha20_block(key, initial_counter.wrapping_add(idx as u32), nonce);
        for (&b, &k) in chunk.iter().zip(block.iter()) {
            out.push(b ^ k);
        }
    }
    out
}

fn poly1305_mac(key: &[u8; 32], aad: &[u8], ciphertext: &[u8]) -> [u8; 16] {
    let r_raw = u128::from_le_bytes(key[..16].try_into().unwrap())
        & 0x0fff_fffc_0fff_fffc_0fff_fffc_0fff_ffffu128;
    let r0 = (r_raw & 0x3ff_ffff) as u64;
    let r1 = ((r_raw >> 26) & 0x3ff_ffff) as u64;
    let r2 = ((r_raw >> 52) & 0x3ff_ffff) as u64;
    let r3 = ((r_raw >> 78) & 0x3ff_ffff) as u64;
    let r4 = ((r_raw >> 104) & 0x3ff_ffff) as u64;

    let s1 = r1 * 5;
    let s2 = r2 * 5;
    let s3 = r3 * 5;
    let s4 = r4 * 5;

    let mut h0 = 0u64;
    let mut h1 = 0u64;
    let mut h2 = 0u64;
    let mut h3 = 0u64;
    let mut h4 = 0u64;

    let mut process_block = |chunk: &[u8], hibit: u64| {
        let mut buf = [0u8; 16];
        buf[..chunk.len()].copy_from_slice(chunk);
        let t = u128::from_le_bytes(buf);
        h0 += (t & 0x3ff_ffff) as u64;
        h1 += ((t >> 26) & 0x3ff_ffff) as u64;
        h2 += ((t >> 52) & 0x3ff_ffff) as u64;
        h3 += ((t >> 78) & 0x3ff_ffff) as u64;
        h4 += ((t >> 104) as u64) | (hibit << 24);

        let d0 = u128::from(h0) * u128::from(r0)
            + u128::from(h1) * u128::from(s4)
            + u128::from(h2) * u128::from(s3)
            + u128::from(h3) * u128::from(s2)
            + u128::from(h4) * u128::from(s1);
        let mut d1 = u128::from(h0) * u128::from(r1)
            + u128::from(h1) * u128::from(r0)
            + u128::from(h2) * u128::from(s4)
            + u128::from(h3) * u128::from(s3)
            + u128::from(h4) * u128::from(s2);
        let mut d2 = u128::from(h0) * u128::from(r2)
            + u128::from(h1) * u128::from(r1)
            + u128::from(h2) * u128::from(r0)
            + u128::from(h3) * u128::from(s4)
            + u128::from(h4) * u128::from(s3);
        let mut d3 = u128::from(h0) * u128::from(r3)
            + u128::from(h1) * u128::from(r2)
            + u128::from(h2) * u128::from(r1)
            + u128::from(h3) * u128::from(r0)
            + u128::from(h4) * u128::from(s4);
        let mut d4 = u128::from(h0) * u128::from(r4)
            + u128::from(h1) * u128::from(r3)
            + u128::from(h2) * u128::from(r2)
            + u128::from(h3) * u128::from(r1)
            + u128::from(h4) * u128::from(r0);

        let mut c = d0 >> 26;
        h0 = (d0 & 0x3ff_ffff) as u64;
        d1 += c;
        c = d1 >> 26;
        h1 = (d1 & 0x3ff_ffff) as u64;
        d2 += c;
        c = d2 >> 26;
        h2 = (d2 & 0x3ff_ffff) as u64;
        d3 += c;
        c = d3 >> 26;
        h3 = (d3 & 0x3ff_ffff) as u64;
        d4 += c;
        c = d4 >> 26;
        h4 = (d4 & 0x3ff_ffff) as u64;
        h0 += (c as u64) * 5;
        c = u128::from(h0 >> 26);
        h0 &= 0x3ff_ffff;
        h1 += c as u64;
    };

    for chunk in aad.chunks(16) {
        process_block(chunk, 1);
    }
    for chunk in ciphertext.chunks(16) {
        process_block(chunk, 1);
    }
    let mut len_block = [0u8; 16];
    len_block[..8].copy_from_slice(&(aad.len() as u64).to_le_bytes());
    len_block[8..].copy_from_slice(&(ciphertext.len() as u64).to_le_bytes());
    process_block(&len_block, 1);

    let mut c = h1 >> 26;
    h1 &= 0x3ff_ffff;
    h2 += c;
    c = h2 >> 26;
    h2 &= 0x3ff_ffff;
    h3 += c;
    c = h3 >> 26;
    h3 &= 0x3ff_ffff;
    h4 += c;
    c = h4 >> 26;
    h4 &= 0x3ff_ffff;
    h0 += c * 5;
    c = h0 >> 26;
    h0 &= 0x3ff_ffff;
    h1 += c;

    let mut g0 = h0 + 5;
    c = g0 >> 26;
    g0 &= 0x3ff_ffff;
    let mut g1 = h1 + c;
    c = g1 >> 26;
    g1 &= 0x3ff_ffff;
    let mut g2 = h2 + c;
    c = g2 >> 26;
    g2 &= 0x3ff_ffff;
    let mut g3 = h3 + c;
    c = g3 >> 26;
    g3 &= 0x3ff_ffff;
    let g4 = (h4 + c).wrapping_sub(1 << 26);

    let mask = (g4 >> 63).wrapping_sub(1);
    g0 &= mask;
    g1 &= mask;
    g2 &= mask;
    g3 &= mask;
    let g4_masked = g4 & mask;
    let nmask = !mask;
    h0 = (h0 & nmask) | g0;
    h1 = (h1 & nmask) | g1;
    h2 = (h2 & nmask) | g2;
    h3 = (h3 & nmask) | g3;
    h4 = (h4 & nmask) | g4_masked;

    let acc = (u128::from(h0))
        | (u128::from(h1) << 26)
        | (u128::from(h2) << 52)
        | (u128::from(h3) << 78)
        | (u128::from(h4) << 104);
    let s = u128::from_le_bytes(key[16..32].try_into().unwrap());
    acc.wrapping_add(s).to_le_bytes()
}

/// Pure-Rust ChaCha20-Poly1305 AEAD decryption (RFC 8439 §2.8).
pub fn chacha20_poly1305_open(
    key_32: &[u8; 32],
    nonce_12: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag_16: &[u8; 16],
) -> Result<Vec<u8>, String> {
    let otk_block = chacha20_block(key_32, 0, nonce_12);
    let otk: [u8; 32] = otk_block[..32].try_into().unwrap();
    let expected = poly1305_mac(&otk, aad, ciphertext);
    if !constant_time_eq(&expected, tag_16) {
        return Err("ChaCha20-Poly1305 authentication tag mismatch.".into());
    }
    Ok(chacha20_xor(key_32, 1, nonce_12, ciphertext))
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum TlsHashAlg {
    Sha256,
    Sha384,
}

impl TlsHashAlg {
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha384 => 48,
        }
    }

    fn hmac(self, key: &[u8], data: &[u8]) -> Vec<u8> {
        match self {
            Self::Sha256 => hmac_sha256(key, data).to_vec(),
            Self::Sha384 => hmac_sha384(key, data).to_vec(),
        }
    }
}

/// TLS 1.3 `HKDF-Expand-Label` (RFC 8446 §7.1).
pub fn hkdf_expand_label(
    hash: TlsHashAlg,
    secret: &[u8],
    label: &[u8],
    context: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let full_label_len = 6 + label.len();
    let mut info = Vec::with_capacity(2 + 1 + full_label_len + 1 + context.len());
    info.extend_from_slice(&(out_len as u16).to_be_bytes());
    info.push(full_label_len as u8);
    info.extend_from_slice(b"tls13 ");
    info.extend_from_slice(label);
    info.push(context.len() as u8);
    info.extend_from_slice(context);

    let mut out = Vec::with_capacity(out_len);
    let mut prev = Vec::new();
    let mut counter = 1u8;
    while out.len() < out_len {
        let mut msg = Vec::with_capacity(prev.len() + info.len() + 1);
        msg.extend_from_slice(&prev);
        msg.extend_from_slice(&info);
        msg.push(counter);
        prev = hash.hmac(secret, &msg);
        let need = (out_len - out.len()).min(prev.len());
        out.extend_from_slice(&prev[..need]);
        counter = counter.wrapping_add(1);
    }
    out
}

/// TLS 1.2 PRF (`P_SHA256` / `P_SHA384`, RFC 5246 §5).
pub fn tls12_prf(
    hash: TlsHashAlg,
    secret: &[u8],
    label: &[u8],
    seed: &[u8],
    out_len: usize,
) -> Vec<u8> {
    let mut label_seed = Vec::with_capacity(label.len() + seed.len());
    label_seed.extend_from_slice(label);
    label_seed.extend_from_slice(seed);

    let mut a = label_seed.clone();
    let mut out = Vec::with_capacity(out_len);
    while out.len() < out_len {
        a = hash.hmac(secret, &a);
        let mut input = Vec::with_capacity(a.len() + label_seed.len());
        input.extend_from_slice(&a);
        input.extend_from_slice(&label_seed);
        let block = hash.hmac(secret, &input);
        let need = (out_len - out.len()).min(block.len());
        out.extend_from_slice(&block[..need]);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn decode_hex(s: &str) -> Vec<u8> {
        let clean: String = s.chars().filter(|c| !c.is_whitespace()).collect();
        (0..clean.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&clean[i..i + 2], 16).unwrap())
            .collect()
    }

    #[test]
    fn aes128_and_aes256_match_fips197_vectors() {
        // FIPS 197 Appendix B (AES-128)
        let k128: [u8; 16] = decode_hex("2b7e151628aed2a6abf7158809cf4f3c")
            .try_into()
            .unwrap();
        let pt: [u8; 16] = decode_hex("3243f6a8885a308d313198a2e0370734")
            .try_into()
            .unwrap();
        assert_eq!(
            Aes128::new(&k128).encrypt_block(pt),
            decode_hex("3925841d02dc09fbdc118597196a0b32").as_slice()
        );

        // FIPS 197 Appendix C.3 (AES-256)
        let k256: [u8; 32] =
            decode_hex("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
                .try_into()
                .unwrap();
        let pt256: [u8; 16] = decode_hex("00112233445566778899aabbccddeeff")
            .try_into()
            .unwrap();
        assert_eq!(
            Aes256::new(&k256).encrypt_block(pt256),
            decode_hex("8ea2b7ca516745bfeafc49904b496089").as_slice()
        );
    }

    #[test]
    fn aes128_cmac_matches_all_4_rfc4493_vectors() {
        let key: [u8; 16] = decode_hex("2b7e151628aed2a6abf7158809cf4f3c")
            .try_into()
            .unwrap();
        // Example 1: M = <empty>
        assert_eq!(
            aes128_cmac(&key, &[]),
            decode_hex("bb1d6929e95937287fa37d129b756746").as_slice()
        );
        // Example 2: Mlen = 16
        let m16 = decode_hex("6bc1bee22e409f96e93d7e117393172a");
        assert_eq!(
            aes128_cmac(&key, &m16),
            decode_hex("070a16b46b4d4144f79bdd9dd04a287c").as_slice()
        );
        // Example 3: Mlen = 40
        let m40 = decode_hex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411",
        );
        assert_eq!(
            aes128_cmac(&key, &m40),
            decode_hex("dfa66747de9ae63030ca32611497c827").as_slice()
        );
        // Example 4: Mlen = 64
        let m64 = decode_hex(
            "6bc1bee22e409f96e93d7e117393172aae2d8a571e03ac9c9eb76fac45af8e5130c81c46a35ce411e5fbc1191a0a52eff69f2445df4f9b17ad2b417be66c3710",
        );
        assert_eq!(
            aes128_cmac(&key, &m64),
            decode_hex("51f0bebf7e3b9d92fc49741779363cfe").as_slice()
        );
    }

    #[test]
    fn aes_gcm_matches_nist_sp800_38d_vectors() {
        // Test Case 4 (AES-128-GCM with AAD)
        let key128 = decode_hex("feffe9928665731c6d6a8f9467308308");
        let iv: [u8; 12] = decode_hex("cafebabefacedbaddecaf888").try_into().unwrap();
        let aad = decode_hex("feedfacedeadbeeffeedfacedeadbeefabaddad2");
        let pt = decode_hex(
            "d9313225f88406e5a55909c5aff5269a86a7a9531534f7da2e4c303d8a318a721c3c0c95956809532fcf0e2449a6b525b16aedf5aa0de657ba637b39",
        );
        let ct = decode_hex(
            "42831ec2217774244b7221b784d0d49ce3aa212f2c02a4e035c17e2329aca12e21d514b25466931c7d8f6a5aac84aa051ba30b396a0aac973d58e091",
        );
        let tag: [u8; 16] = decode_hex("5bc94fbc3221a5db94fae95ae7121a47")
            .try_into()
            .unwrap();
        assert_eq!(aes_gcm_open(&key128, &iv, &aad, &ct, &tag).unwrap(), pt);
        let mut bad_tag = tag;
        bad_tag[0] ^= 1;
        assert!(aes_gcm_open(&key128, &iv, &aad, &ct, &bad_tag).is_err());

        // Test Case 16 (AES-256-GCM with AAD)
        let key256 = decode_hex("feffe9928665731c6d6a8f9467308308feffe9928665731c6d6a8f9467308308");
        let ct256 = decode_hex(
            "522dc1f099567d07f47f37a32a84427d643a8cdcbfe5c0c97598a2bd2555d1aa8cb08e48590dbb3da7b08b1056828838c5f61e6393ba7a0abcc9f662",
        );
        let tag256: [u8; 16] = decode_hex("76fc6ece0f4e1768cddf8853bb2d551b")
            .try_into()
            .unwrap();
        assert_eq!(
            aes_gcm_open(&key256, &iv, &aad, &ct256, &tag256).unwrap(),
            pt
        );
    }

    #[test]
    fn chacha20_poly1305_matches_rfc8439_section_2_8_2() {
        let key: [u8; 32] =
            decode_hex("808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9f")
                .try_into()
                .unwrap();
        let nonce: [u8; 12] = decode_hex("070000004041424344454647").try_into().unwrap();
        let aad = decode_hex("50515253c0c1c2c3c4c5c6c7");
        let ct = decode_hex(
            "d31a8d34648e60db7b86afbc53ef7ec2a4aded51296e08fea9e2b5a736ee62d63dbea45e8ca9671282fafb69da92728b1a71de0a9e060b2905d6a5b67ecd3b3692ddbd7f2d778b8c9803aee328091b58fab324e4fad675945585808b4831d7bc3ff4def08e4b7a9de576d26586cec64b6116",
        );
        let tag: [u8; 16] = decode_hex("1ae10b594f09e26a7e902ecbd0600691")
            .try_into()
            .unwrap();
        let pt = chacha20_poly1305_open(&key, &nonce, &aad, &ct, &tag).unwrap();
        assert_eq!(
            pt,
            b"Ladies and Gentlemen of the class of '99: If I could offer you only one tip for the future, sunscreen would be it."
        );
        let mut bad_tag = tag;
        bad_tag[15] ^= 1;
        assert!(chacha20_poly1305_open(&key, &nonce, &aad, &ct, &bad_tag).is_err());
    }
}
