#![forbid(unsafe_code)]

// AVB RSA public keys encode a modulus and two derived Montgomery values.
// Verification uses the existing integer library to derive its own parameters.
use p256::elliptic_curve::bigint::{
    Odd, U64, Uint,
    modular::{FixedMontyForm, FixedMontyParams},
    nlimbs,
};

pub fn verify_metadata_signature(
    algorithm: u32,
    key: &[u8],
    signature: &[u8],
    digest: &[u8],
) -> Result<(), String> {
    let (bits, der): (usize, &[u8]) = match algorithm {
        1..=3 => (
            2048usize << (algorithm - 1),
            b"\x30\x31\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x01\x05\x00\x04\x20",
        ),
        4..=6 => (
            2048usize << (algorithm - 4),
            b"\x30\x51\x30\x0d\x06\x09\x60\x86\x48\x01\x65\x03\x04\x02\x03\x05\x00\x04\x40",
        ),
        _ => return Err("Unsupported AVB RSA signature algorithm.".into()),
    };
    let width = bits / 8;
    if key.len() != 8 + width * 2
        || signature.len() != width
        || u32::from_be_bytes(key[..4].try_into().unwrap()) as usize != bits
        || key[8] & 0x80 == 0
        || digest.len() != usize::from(der[der.len() - 1])
    {
        return Err("Invalid AVB RSA key, signature or digest size.".into());
    }
    // Compare the full RFC 8017 EMSA-PKCS1-v1_5 encoding.
    let mut expected = vec![0xff; width];
    expected[..2].copy_from_slice(&[0, 1]);
    let at = width - der.len() - digest.len();
    expected[at - 1] = 0;
    expected[at..at + der.len()].copy_from_slice(der);
    expected[at + der.len()..].copy_from_slice(digest);
    let modulus = &key[8..8 + width];
    let valid = match bits {
        2048 => verify::<{ nlimbs(2048) }>(modulus, signature, &expected),
        4096 => verify::<{ nlimbs(4096) }>(modulus, signature, &expected),
        8192 => verify::<{ nlimbs(8192) }>(modulus, signature, &expected),
        _ => unreachable!(),
    };
    if valid {
        Ok(())
    } else {
        Err("AVB metadata RSA signature mismatch.".into())
    }
}

fn verify<const LIMBS: usize>(modulus: &[u8], signature: &[u8], expected: &[u8]) -> bool {
    let modulus = Uint::<LIMBS>::from_be_slice(modulus);
    let signature = Uint::<LIMBS>::from_be_slice(signature);
    if signature >= modulus {
        return false;
    }
    let Some(modulus) = Option::from(Odd::new(modulus)) else {
        return false;
    };
    let parameters = FixedMontyParams::new(modulus);
    let recovered = FixedMontyForm::new(&signature, &parameters)
        .pow_vartime(&U64::from_u64(65_537))
        .retrieve();
    recovered == Uint::<LIMBS>::from_be_slice(expected)
}
