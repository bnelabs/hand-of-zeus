use std::collections::BTreeMap;
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_analysis::signatures::detect_hardware_crypto;
use zeus_dynamic::string_decrypt::{DecryptStringsConfig, decrypt_strings_auto};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> TempDirGuard {
    let p = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&p).expect("mkdir temp");
    TempDirGuard(p)
}

fn xor_encode(s: &str, key: u8) -> String {
    s.bytes()
        .enumerate()
        .map(|(i, b)| format!("0x{:02X}", b ^ key.wrapping_add((i as u8).wrapping_mul(7))))
        .collect::<Vec<_>>()
        .join(", ")
}

#[test]
fn rolling_xor_six_callsites_recovered_with_provenance() {
    let dir = temp_dir("hoz_strdec_xor");
    let src_path = dir.0.join("xor_str.c");
    let bin_path = dir.0.join("xor_str");

    let secrets = [
        ("https://alpha.example.invalid/beacon", 0x31u8),
        ("X-Auth-Token: 9f8e7d6c5b4a", 0x55u8),
        ("cfg/telemetry/prod.json", 0x73u8),
        ("POST /v2/handshake", 0x9Au8),
        ("error: signature mismatch", 0xC1u8),
        ("cmd_exec_sandbox_ready", 0xE7u8),
    ];

    let mut enc_defs = String::new();
    let mut call_lines = String::new();
    for (idx, (s, k)) in secrets.iter().enumerate() {
        enc_defs.push_str(&format!(
            "static const uint8_t enc_{idx}[] = {{ {} }};\n",
            xor_encode(s, *k)
        ));
        call_lines.push_str(&format!(
            "    decrypt_rolling(buf, enc_{idx}, sizeof(enc_{idx}), 0x{k:02X});\n    acc += buf[0];\n"
        ));
    }

    let c_src = format!(
        r#"
#include <stdint.h>
#include <stddef.h>

{enc_defs}

__attribute__((noinline))
char *decrypt_rolling(char *out, const uint8_t *in, size_t len, uint8_t key) {{
    for (size_t i = 0; i < len; i++) {{
        out[i] = (char)(in[i] ^ (uint8_t)(key + (uint8_t)(i * 7)));
    }}
    out[len] = 0;
    return out;
}}

__attribute__((noinline))
int dispatch_all(void) {{
    char buf[128];
    volatile int acc = 0;
{call_lines}
    return acc;
}}

int main(void) {{
    return dispatch_all() > 0 ? 0 : 1;
}}
"#
    );
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run gcc");
    assert!(st.success(), "gcc compile failed");

    let raw = std::fs::read(&bin_path).expect("read elf");
    // Confirm zero plaintext secrets exist in the binary bytes.
    for (s, _) in secrets {
        assert!(
            !raw.windows(s.len()).any(|w| w == s.as_bytes()),
            "plaintext secret leaked into binary: {s}"
        );
    }

    let bytes = Arc::<[u8]>::from(raw.as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes, layout, &mut |_| {});

    let res = decrypt_strings_auto(
        &analysis,
        &DecryptStringsConfig {
            max_candidates: 8,
            max_callsites: 32,
            max_steps: 50_000,
        },
    );
    let mut found = 0usize;
    for (s, _) in secrets {
        if let Some(hit) = res.recovered_strings.iter().find(|r| r.text == s) {
            assert!(hit.call_site.is_some(), "expected call_site for {s}");
            assert_ne!(hit.decryptor, 0, "expected decryptor VA for {s}");
            found += 1;
        }
    }
    assert!(
        found >= 5,
        "expected >= 5/6 rolling-XOR strings recovered, got {found}/6: {:?}",
        res.recovered_strings
    );
}

#[test]
fn stack_rc4_secret_recovered_and_sbox_detected() {
    let dir = temp_dir("hoz_strdec_rc4");
    let src_path = dir.0.join("rc4_str.c");
    let bin_path = dir.0.join("rc4_str");

    let key = b"K3y!9";
    let secret = b"RC4_STACK_SECRET_OK!";
    let mut sbox = [0u8; 256];
    for (i, slot) in sbox.iter_mut().enumerate() {
        *slot = i as u8;
    }
    let mut j = 0u8;
    for i in 0..256 {
        j = j.wrapping_add(sbox[i]).wrapping_add(key[i % key.len()]);
        sbox.swap(i, j as usize);
    }
    let (mut ii, mut jj) = (0u8, 0u8);
    let ct: Vec<String> = secret
        .iter()
        .map(|&p| {
            ii = ii.wrapping_add(1);
            jj = jj.wrapping_add(sbox[ii as usize]);
            sbox.swap(ii as usize, jj as usize);
            let k = sbox[sbox[ii as usize].wrapping_add(sbox[jj as usize]) as usize];
            format!("0x{:02X}", p ^ k)
        })
        .collect();
    let ct_lit = ct.join(", ");

    let c_src = format!(
        r#"
#include <stdint.h>
#include <stddef.h>

static const uint8_t rc4_ct[] = {{ {ct_lit} }};
static const uint8_t rc4_key[] = "K3y!9";

__attribute__((noinline))
int rc4_decrypt_stack(void) {{
    uint8_t s[256];
    for (int i = 0; i < 256; i++) s[i] = (uint8_t)i;
    uint8_t j = 0;
    for (int i = 0; i < 256; i++) {{
        j = (uint8_t)(j + s[i] + rc4_key[i % 5]);
        uint8_t t = s[i]; s[i] = s[j]; s[j] = t;
    }}
    char out[64];
    uint8_t ii = 0, jj = 0;
    for (size_t k = 0; k < sizeof(rc4_ct); k++) {{
        ii = (uint8_t)(ii + 1);
        jj = (uint8_t)(jj + s[ii]);
        uint8_t t = s[ii]; s[ii] = s[jj]; s[jj] = t;
        uint8_t ks = s[(uint8_t)(s[ii] + s[jj])];
        out[k] = (char)(rc4_ct[k] ^ ks);
    }}
    out[sizeof(rc4_ct)] = 0;
    return (int)(unsigned char)out[0];
}}

int main(void) {{
    return rc4_decrypt_stack() == 'R' ? 0 : 1;
}}
"#
    );
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run gcc");
    assert!(st.success(), "gcc compile failed");

    let raw = std::fs::read(&bin_path).expect("read elf");
    assert!(!raw.windows(secret.len()).any(|w| w == secret));

    let bytes = Arc::<[u8]>::from(raw.as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes, layout, &mut |_| {});

    let res = decrypt_strings_auto(
        &analysis,
        &DecryptStringsConfig {
            max_candidates: 8,
            max_callsites: 16,
            max_steps: 100_000,
        },
    );
    assert!(
        res.recovered_strings
            .iter()
            .any(|s| s.text == "RC4_STACK_SECRET_OK!"),
        "expected RC4_STACK_SECRET_OK!, got {:?}",
        res.recovered_strings
    );
    assert!(
        res.runtime_crypto_tables
            .iter()
            .any(|t| t.kind == "rc4_sbox_permutation"),
        "expected rc4_sbox_permutation detected, got {:?}",
        res.runtime_crypto_tables
    );
}

#[test]
fn hardware_aesni_and_runtime_generated_aes_sbox_detected() {
    let dir = temp_dir("hoz_hw_rt_aes");
    let src_path = dir.0.join("aes_hw_rt.c");
    let bin_path = dir.0.join("aes_hw_rt");

    let c_src = r#"
#include <stdint.h>
#include <wmmintrin.h>

static inline uint8_t rotl8(uint8_t x, int shift) {
    return (uint8_t)((x << shift) | (x >> (8 - shift)));
}

uint8_t g_sbox[256];

__attribute__((noinline))
uint8_t *generate_aes_sbox(void) {
    uint8_t p = 1, q = 1;
    do {
        p = (uint8_t)(p ^ (p << 1) ^ ((p & 0x80) ? 0x1B : 0));
        q ^= (uint8_t)(q << 1);
        q ^= (uint8_t)(q << 2);
        q ^= (uint8_t)(q << 4);
        q ^= (uint8_t)((q & 0x80) ? 0x09 : 0);
        uint8_t xformed = (uint8_t)(q ^ rotl8(q, 1) ^ rotl8(q, 2) ^ rotl8(q, 3) ^ rotl8(q, 4));
        g_sbox[p] = (uint8_t)(xformed ^ 0x63);
    } while (p != 1);
    g_sbox[0] = 0x63;
    return g_sbox;
}

__attribute__((noinline))
uint64_t hw_aes_round(uint64_t lo, uint64_t hi) {
    __m128i st = _mm_set_epi64x((long long)hi, (long long)lo);
    __m128i rk = _mm_set_epi64x(0x0102030405060708LL, 0x1112131415161718LL);
    st = _mm_aesenc_si128(st, rk);
    st = _mm_aesenclast_si128(st, rk);
    return (uint64_t)_mm_cvtsi128_si64(st);
}

int main(void) {
    return (generate_aes_sbox()[0] == 0x63 && hw_aes_round(1, 2) != 0) ? 0 : 1;
}
"#;
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-maes", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run gcc");
    assert!(st.success(), "gcc -maes compile failed");

    let raw = std::fs::read(&bin_path).expect("read elf");
    // Confirm NO static AES S-box exists on disk.
    const AES_HEAD: [u8; 8] = [0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5];
    assert!(
        !raw.windows(AES_HEAD.len()).any(|w| w == AES_HEAD),
        "static AES S-box unexpectedly present on disk"
    );

    let bytes = Arc::<[u8]>::from(raw.as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes, layout, &mut |_| {});

    let hw = detect_hardware_crypto(&analysis);
    assert!(
        hw.iter()
            .any(|h| h.algorithm == "AES-NI" && h.instruction == "aesenc"),
        "expected AES-NI aesenc hit, got: {hw:?}"
    );

    // Emulate the S-box generator function and verify runtime AES S-box detection.
    let mut found_rt = false;
    let mut diags = Vec::new();
    for f in &analysis.functions {
        let mut regs = BTreeMap::new();
        regs.insert("rdi".into(), 1);
        regs.insert("rsi".into(), 2);
        if let Ok(res) =
            zeus_dynamic::emulate_analysis_function(&analysis, f.start, &regs, &[], 200_000)
        {
            if res
                .runtime_crypto_tables
                .iter()
                .any(|t| t.kind == "aes_forward_sbox")
            {
                found_rt = true;
                break;
            }
            diags.push(format!(
                "0x{:x} ({}): stop={:?} steps={} unlifted={} written={:?} tables={:?}",
                f.start,
                f.name,
                res.stop_reason,
                res.steps_executed,
                res.unlifted_steps,
                res.written_ranges
                    .iter()
                    .map(|(a, b)| (format!("0x{a:x}"), b.len()))
                    .collect::<Vec<_>>(),
                res.runtime_crypto_tables
            ));
        }
    }
    assert!(
        found_rt,
        "expected runtime-generated aes_forward_sbox detected; diags={diags:#?}"
    );
}
