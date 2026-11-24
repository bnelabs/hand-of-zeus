//! Firmware security triage (secret/credential/URL/service hunter) and
//! visual binary forensics (Chi-square uniformity + 2D Hilbert space-filling curve map).

use memchr::memmem;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TriageFinding {
    pub category: String,
    pub severity: String,
    pub offset: usize,
    pub excerpt: String,
}

/// Scan raw firmware or extracted file bytes for hardcoded secrets, keys, shadow hashes, URLs, and risky services.
pub fn triage_bytes(bytes: &[u8], max_findings: usize) -> Vec<TriageFinding> {
    let probes: &[(&[u8], &str, &str)] = &[
        (b"-----BEGIN RSA PRIVATE KEY-----", "private_key", "high"),
        (b"-----BEGIN EC PRIVATE KEY-----", "private_key", "high"),
        (b"-----BEGIN PRIVATE KEY-----", "private_key", "high"),
        (
            b"-----BEGIN OPENSSH PRIVATE KEY-----",
            "private_key",
            "high",
        ),
        (b"-----BEGIN CERTIFICATE-----", "certificate", "info"),
        (b"root:$1$", "shadow_hash", "high"),
        (b"root:$5$", "shadow_hash", "high"),
        (b"root:$6$", "shadow_hash", "high"),
        (b"root:$y$", "shadow_hash", "high"),
        (b"password=", "hardcoded_secret", "medium"),
        (b"passwd=", "hardcoded_secret", "medium"),
        (b"api_key=", "hardcoded_secret", "medium"),
        (b"AKIA", "aws_access_key_candidate", "high"),
        (b"telnetd", "insecure_service", "medium"),
        (b"https://", "endpoint_url", "info"),
        (b"http://", "endpoint_url", "info"),
    ];

    let mut findings = Vec::new();
    for &(needle, category, severity) in probes {
        for offset in memmem::find_iter(bytes, needle) {
            if findings.len() >= max_findings {
                return findings;
            }
            let end = bytes[offset..]
                .iter()
                .take(96)
                .position(|&b| b == 0 || b == b'\n' || b == b'\r' || !(0x20..0x7f).contains(&b))
                .map_or((offset + 96).min(bytes.len()), |rel| offset + rel);
            let excerpt = String::from_utf8_lossy(&bytes[offset..end]).into_owned();
            findings.push(TriageFinding {
                category: category.into(),
                severity: severity.into(),
                offset,
                excerpt,
            });
        }
    }
    findings.sort_by_key(|f| f.offset);
    findings
}

/// Byte class classification for Hilbert 2D binary visualization (binvis-style).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ByteClass {
    Zero,
    AsciiText,
    LowBinary,
    HighEntropyOrBinary,
    PaddingFF,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct HilbertMap {
    /// Grid side length (`2^order`, e.g. 64 or 128).
    pub side: usize,
    /// Flattened row-major `side * side` grid of byte classifications.
    pub cells: Vec<ByteClass>,
}

/// Compute a 2D Hilbert space-filling curve map of `bytes` (`order` in 2..=8, i.e., 4x4 to 256x256).
pub fn hilbert_map(bytes: &[u8], order: u32) -> HilbertMap {
    let order = order.clamp(2, 8);
    let side = 1usize << order;
    let total = side * side;
    let mut cells = vec![ByteClass::Zero; total];
    if bytes.is_empty() {
        return HilbertMap { side, cells };
    }

    for d in 0..total {
        let start = (d * bytes.len()) / total;
        let end = (((d + 1) * bytes.len()) / total)
            .max(start + 1)
            .min(bytes.len());
        let window = &bytes[start..end];
        let class = classify_window(window);
        let (x, y) = hilbert_d2xy(side, d);
        cells[y * side + x] = class;
    }

    HilbertMap { side, cells }
}

/// Map 1D Hilbert index `d` in `0..n*n` to 2D coordinates `(x, y)` (standard iterative algorithm).
pub fn hilbert_d2xy(n: usize, mut d: usize) -> (usize, usize) {
    let mut x = 0usize;
    let mut y = 0usize;
    let mut s = 1usize;
    while s < n {
        let rx = 1 & (d / 2);
        let ry = 1 & (d ^ rx);
        if ry == 0 {
            if rx == 1 {
                x = s - 1 - x;
                y = s - 1 - y;
            }
            std::mem::swap(&mut x, &mut y);
        }
        x += s * rx;
        y += s * ry;
        d /= 4;
        s *= 2;
    }
    (x, y)
}

fn classify_window(window: &[u8]) -> ByteClass {
    if window.iter().all(|&b| b == 0x00) {
        return ByteClass::Zero;
    }
    if window.iter().all(|&b| b == 0xff) {
        return ByteClass::PaddingFF;
    }
    let ascii = window
        .iter()
        .filter(|&&b| b == b'\n' || b == b'\r' || b == b'\t' || (0x20..0x7f).contains(&b))
        .count();
    if ascii * 10 >= window.len() * 8 {
        return ByteClass::AsciiText;
    }
    let entropy = crate::shannon_entropy(window);
    if entropy >= 7.0 {
        ByteClass::HighEntropyOrBinary
    } else {
        ByteClass::LowBinary
    }
}

/// Compute Chi-square uniformity statistic over byte frequencies (values near ~255 suggest encrypted/compressed data).
pub fn chi_square(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let expected = bytes.len() as f64 / 256.0;
    counts
        .iter()
        .map(|&c| {
            let diff = c as f64 - expected;
            (diff * diff) / expected
        })
        .sum()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn triage_and_hilbert_map_classify_secrets_and_regions() {
        let sample = b"\x00\x00\x00\x00root:$6$salt$hash:0:0\nhttp://192.168.1.1/login\x00password=zeus123\xff\xff\xff\xff";
        let findings = triage_bytes(sample, 32);
        let cats: Vec<&str> = findings.iter().map(|f| f.category.as_str()).collect();
        assert!(cats.contains(&"shadow_hash"), "{cats:?}");
        assert!(cats.contains(&"endpoint_url"), "{cats:?}");
        assert!(cats.contains(&"hardcoded_secret"), "{cats:?}");

        let map = hilbert_map(sample, 3);
        assert_eq!(map.side, 8);
        assert_eq!(map.cells.len(), 64);
        assert!(chi_square(sample) > 0.0);
    }
}
