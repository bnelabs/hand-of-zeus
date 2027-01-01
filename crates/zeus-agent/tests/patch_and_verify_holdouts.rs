#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_agent::{InputKind, Launch, Session, ToolProfileSet};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let p = std::env::temp_dir().join(format!(
            "{prefix}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&p).expect("create temp dir");
        Self(p)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

const ITERATED_SHA256_C: &str = r#"
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static const uint32_t K[64] = {
    0x428a2f98u,0x71374491u,0xb5c0fbcfu,0xe9b5dba5u,0x3956c25bu,0x59f111f1u,0x923f82a4u,0xab1c5ed5u,
    0xd807aa98u,0x12835b01u,0x243185beu,0x550c7dc3u,0x72be5d74u,0x80deb1feu,0x9bdc06a7u,0xc19bf174u,
    0xe49b69c1u,0xefbe4786u,0x0fc19dc6u,0x240ca1ccu,0x2de92c6fu,0x4a7484aau,0x5cb0a9dcu,0x76f988dau,
    0x983e5152u,0xa831c66du,0xb00327c8u,0xbf597fc7u,0xc6e00bf3u,0xd5a79147u,0x06ca6351u,0x14292967u,
    0x27b70a85u,0x2e1b2138u,0x4d2c6dfcu,0x53380d13u,0x650a7354u,0x766a0abbu,0x81c2c92eu,0x92722c85u,
    0xa2bfe8a1u,0xa81a664bu,0xc24b8b70u,0xc76c51a3u,0xd192e819u,0xd6990624u,0xf40e3585u,0x106aa070u,
    0x19a4c116u,0x1e376c08u,0x2748774cu,0x34b0bcb5u,0x391c0cb3u,0x4ed8aa4au,0x5b9cca4fu,0x682e6ff3u,
    0x748f82eeu,0x78a5636fu,0x84c87814u,0x8cc70208u,0x90befffau,0xa4506cebu,0xbef9a3f7u,0xc67178f2u
};

static uint32_t rotr(uint32_t x, uint32_t n) { return (x >> n) | (x << (32u - n)); }

static void sha256_block(uint32_t h[8], const uint8_t blk[64]) {
    uint32_t w[64];
    for (int i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i*4] << 24) | ((uint32_t)blk[i*4+1] << 16)
             | ((uint32_t)blk[i*4+2] << 8) | (uint32_t)blk[i*4+3];
    }
    for (int i = 16; i < 64; i++) {
        uint32_t s0 = rotr(w[i-15], 7) ^ rotr(w[i-15], 18) ^ (w[i-15] >> 3);
        uint32_t s1 = rotr(w[i-2], 17) ^ rotr(w[i-2], 19) ^ (w[i-2] >> 10);
        w[i] = w[i-16] + s0 + w[i-7] + s1;
    }
    uint32_t a=h[0], b=h[1], c=h[2], d=h[3], e=h[4], f=h[5], g=h[6], hh=h[7];
    for (int i = 0; i < 64; i++) {
        uint32_t S1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25);
        uint32_t ch = (e & f) ^ ((~e) & g);
        uint32_t t1 = hh + S1 + ch + K[i] + w[i];
        uint32_t S0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22);
        uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2 = S0 + maj;
        hh = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }
    h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e; h[5]+=f; h[6]+=g; h[7]+=hh;
}

static void sha256_once(const uint8_t *msg, size_t len, uint8_t out[32]) {
    uint32_t h[8] = {
        0x6a09e667u,0xbb67ae85u,0x3c6ef372u,0xa54ff53au,
        0x510e527fu,0x9b05688cu,0x1f83d9abu,0x5be0cd19u
    };
    uint8_t blk[64];
    size_t off = 0;
    while (len - off >= 64) {
        sha256_block(h, msg + off);
        off += 64;
    }
    memset(blk, 0, sizeof(blk));
    size_t rem = len - off;
    if (rem) memcpy(blk, msg + off, rem);
    blk[rem] = 0x80;
    if (rem >= 56) {
        sha256_block(h, blk);
        memset(blk, 0, sizeof(blk));
    }
    uint64_t bits = (uint64_t)len * 8u;
    for (int i = 0; i < 8; i++) blk[63 - i] = (uint8_t)(bits >> (i * 8));
    sha256_block(h, blk);
    for (int i = 0; i < 8; i++) {
        out[i*4]   = (uint8_t)(h[i] >> 24);
        out[i*4+1] = (uint8_t)(h[i] >> 16);
        out[i*4+2] = (uint8_t)(h[i] >> 8);
        out[i*4+3] = (uint8_t)(h[i]);
    }
}

__attribute__((noinline))
static int check_password(const char *pw) {
    static const uint8_t target[32] = {
        0xde,0xad,0xbe,0xef,0x01,0x23,0x45,0x67,0x89,0xab,0xcd,0xef,0xfe,0xdc,0xba,0x98,
        0x11,0x22,0x33,0x44,0x55,0x66,0x77,0x88,0x99,0xaa,0xbb,0xcc,0xdd,0xee,0xff,0x00
    };
    uint8_t buf[32];
    sha256_once((const uint8_t *)pw, strlen(pw), buf);
    for (int r = 0; r < 1000; r++) {
        uint8_t next[32];
        sha256_once(buf, 32, next);
        memcpy(buf, next, 32);
    }
    return memcmp(buf, target, 32) == 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    if (check_password(argv[1])) {
        puts("UNLOCKED");
        return 0;
    } else {
        puts("LOCKED");
        return 1;
    }
}
"#;

fn find_string_addr(session: &mut Session, needle: &str) -> String {
    let resp = session
        .call_json("zeus_list", json!({ "kind": "strings", "query": needle }))
        .expect("list strings");
    resp["items"]
        .as_array()
        .expect("items array")
        .iter()
        .find(|item| {
            item["text"]
                .as_str()
                .or_else(|| item["value"].as_str())
                .or_else(|| item["name"].as_str())
                .is_some_and(|s| s == needle)
        })
        .and_then(|item| {
            item["location"]["address"]
                .as_str()
                .or_else(|| item["address"].as_str())
        })
        .unwrap_or_else(|| panic!("string `{needle}` not found in {resp}"))
        .to_owned()
}

fn find_branch_before_puts(session: &mut Session, ref_func: &str) -> (String, String, String) {
    let fn_json = session
        .call_json(
            "zeus_function",
            json!({ "location": ref_func, "view": "assembly" }),
        )
        .expect("zeus_function");
    let lines = fn_json["instructions"]
        .as_array()
        .or_else(|| fn_json["lines"].as_array())
        .or_else(|| fn_json["items"].as_array())
        .unwrap_or_else(|| panic!("missing instructions in {fn_json}"));

    // Find the conditional jump (`je` / `jne` / `jz` / `jnz`) guarding the decision after `call`.
    let mut saw_call = false;
    for ins in lines {
        let text = ins["text"]
            .as_str()
            .or_else(|| ins["disassembly"].as_str())
            .or_else(|| ins["assembly"].as_str())
            .or_else(|| ins["mnemonic"].as_str())
            .unwrap_or("");
        let addr = ins["location"]["address"]
            .as_str()
            .or_else(|| ins["address"].as_str())
            .unwrap_or("");
        let lower = text.to_ascii_lowercase();
        let mnem = lower.split_whitespace().next().unwrap_or("");
        if mnem == "call" {
            saw_call = true;
            continue;
        }
        if saw_call && matches!(mnem, "je" | "jz" | "jne" | "jnz") {
            let target = ins["operands"]
                .as_str()
                .and_then(|s| s.split_whitespace().next())
                .or_else(|| {
                    ins["targets"]
                        .as_array()
                        .and_then(|a| a.first())
                        .and_then(|v| v.as_str())
                })
                .or_else(|| text.split_whitespace().nth(1))
                .unwrap_or_else(|| panic!("no branch target in {ins}"))
                .to_owned();
            return (addr.to_owned(), mnem.to_owned(), target);
        }
    }
    panic!("no decision branch found in {fn_json}");
}

#[test]
fn stripped_iterated_sha256_elf64_final_branch_patch_and_export_unlocks_natively() {
    let dir = TempDirGuard::new("hoz_patch_sha256");
    let src_path = dir.path().join("gate.c");
    let bin_path = dir.path().join("gate");
    let patched_path = dir.path().join("gate_patched");

    std::fs::write(&src_path, ITERATED_SHA256_C).expect("write C source");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("compile gate.c");
    assert!(st.success(), "gcc failed");

    // 1. Original stripped binary rejects wrong password
    let orig_out = Command::new(&bin_path)
        .arg("wrong-password")
        .output()
        .expect("run original");
    assert_eq!(
        orig_out.status.code(),
        Some(1),
        "expected exit 1 on wrong pw"
    );
    assert!(
        String::from_utf8_lossy(&orig_out.stdout).contains("LOCKED"),
        "expected LOCKED"
    );

    // 2. Open with Session and locate decision branch via MCP tools (no password recovery)
    let mut session = Session::new(Launch {
        input: Some(bin_path.clone()),
        kind: InputKind::File,
        tools: ToolProfileSet::all(),
        ..Launch::default()
    });
    let _overview = session
        .call_json("zeus_overview", json!({}))
        .expect("overview");

    let unlocked_va = find_string_addr(&mut session, "UNLOCKED");
    let xrefs = session
        .call_json("zeus_references", json!({ "location": unlocked_va }))
        .expect("xrefs to UNLOCKED");
    let ref_item = xrefs["references"]
        .as_array()
        .or_else(|| xrefs["items"].as_array())
        .and_then(|arr| arr.first())
        .unwrap_or_else(|| panic!("no xrefs to UNLOCKED: {xrefs}"));
    let ref_func = ref_item["function"]["address"]
        .as_str()
        .or_else(|| ref_item["function"].as_str())
        .or_else(|| ref_item["from"]["address"].as_str())
        .or_else(|| ref_item["location"]["address"].as_str())
        .or_else(|| ref_item["address"].as_str())
        .or_else(|| ref_item["from"].as_str())
        .unwrap_or_else(|| panic!("no ref func in {ref_item}"));

    let (branch_va, branch_mnem, branch_target) = find_branch_before_puts(&mut session, ref_func);
    eprintln!(
        "[patch_sha256] unlocked={unlocked_va} ref_func={ref_func} branch={branch_va} ({branch_mnem} {branch_target})"
    );

    // Check whether `UNLOCKED` is the fallthrough (`je`/`jz` jumps over UNLOCKED to LOCKED)
    // or the taken branch (`jne`/`jnz` jumps to UNLOCKED).
    let patch_resp = if matches!(branch_mnem.as_str(), "je" | "jz") {
        session
            .call_json(
                "zeus_patch",
                json!({ "action": "nop", "location": branch_va }),
            )
            .expect("nop decision branch")
    } else {
        session
            .call_json(
                "zeus_patch",
                json!({
                    "action": "assemble",
                    "location": branch_va,
                    "assembly": format!("jmp {branch_target}")
                }),
            )
            .expect("assemble unconditional jmp")
    };
    assert!(patch_resp["id"].is_u64(), "expected patch id: {patch_resp}");

    // 3. Export patched ELF via zeus_patch action="export"
    let export_resp: Value = session
        .call_json(
            "zeus_patch",
            json!({
                "action": "export",
                "output_path": patched_path.display().to_string()
            }),
        )
        .expect("export patched ELF");
    assert_eq!(export_resp["action"], json!("export"));
    assert_eq!(export_resp["report"]["patches_applied"], json!(1));
    assert_ne!(
        export_resp["report"]["before_sha256"],
        export_resp["report"]["after_sha256"]
    );

    // 4. Native execution of exported patched ELF with wrong password must print UNLOCKED & exit 0
    let patched_out = Command::new(&patched_path)
        .arg("wrong-password")
        .output()
        .expect("run patched ELF");
    eprintln!(
        "[patch_sha256] patched rc={:?} stdout={:?}",
        patched_out.status.code(),
        String::from_utf8_lossy(&patched_out.stdout)
    );
    assert_eq!(
        patched_out.status.code(),
        Some(0),
        "expected exit 0 on patched ELF, stderr={}",
        String::from_utf8_lossy(&patched_out.stderr)
    );
    assert!(
        String::from_utf8_lossy(&patched_out.stdout).contains("UNLOCKED"),
        "expected UNLOCKED on patched ELF"
    );
}
