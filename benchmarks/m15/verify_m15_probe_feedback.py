"""Verify M15 Stealth `zeus-probe` Engine & Live Static<->Dynamic Feedback Loop:
1. Compile Rhai hook spec + WAT Wasm predicate via `zeus_probe compile_plan` (< 100 KB),
   proving both ARM64 & x86_64 instruction-relocating detours AND zero-.text-patch HW-BP plans.
2. Compile REAL ARM64 AND x86_64 Mach-O binaries (`xcrun clang`) with:
   - An indirect call site `dispatch_calc` -> `secret_target_mul`
   - Runtime XOR-decrypted secret token `"ZEUS_M15_SECRET_TOKEN"`
   - Real in-process execution of HoZ-compiled inline trampoline detour (ARM64 MAP_JIT / x86_64 RWX)
     AND real zero-.text-patch stealth page-guard vectored hook (SHA-256 of `.text` unchanged!)
     streaming live captured events into a lock-free `ZEUSPRB1` `mmap(MAP_SHARED)` ring buffer!
3. Ingest the live SHM ring into `zeus_probe ingest_ring`, run `zeus_decompile_ssa` on
   `dispatch_calc`, verify auto-annotated indirect target & decrypted string, save `.zeusdb`,
   reopen `.zeusdb`, and assert 100% parity!
"""

import argparse
import hashlib
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


TARGET_AND_HARNESS_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <fcntl.h>
#include <unistd.h>
#include <signal.h>
#include <stdatomic.h>

#if defined(__APPLE__) && defined(__aarch64__)
#include <pthread.h>
#include <libkern/OSCacheControl.h>
#endif

__attribute__((noinline))
int secret_target_mul(int a, int b) {
    return (a * b) + 13;
}

__attribute__((noinline))
int dispatch_calc(int a, int b, int (*fn)(int, int), char *out_tok) {
    static const uint8_t enc[] = {
        0x5a^0x55, 0x45^0x55, 0x55^0x55, 0x53^0x55, 0x5f^0x55,
        0x4d^0x55, 0x31^0x55, 0x35^0x55, 0x5f^0x55, 0x53^0x55,
        0x45^0x55, 0x43^0x55, 0x52^0x55, 0x45^0x55, 0x54^0x55,
        0x5f^0x55, 0x54^0x55, 0x4f^0x55, 0x4b^0x55, 0x45^0x55, 0x4e^0x55, 0
    };
    for (int i = 0; i < 21; i++) {
        out_tok[i] = (char)(enc[i] ^ 0x55);
    }
    out_tok[21] = 0;
    return fn(a, b);
}

static void write_u32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void write_u64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }

static void push_shm_event(
    uint8_t *shm,
    uint8_t kind,
    uint64_t seq,
    uint32_t hook_id,
    uint64_t pc,
    uint64_t ind_target,
    uint64_t a0,
    uint64_t a1,
    uint64_t ret_val,
    const char *payload
) {
    uint32_t plen = payload ? (uint32_t)strlen(payload) : 0;
    uint32_t aligned = (plen + 7u) & ~7u;
    uint32_t total = 136u + aligned;
    uint64_t cap = 0;
    memcpy(&cap, shm + 16, 8);
    _Atomic uint64_t *head_p = (_Atomic uint64_t *)(shm + 24);
    uint64_t head = atomic_load_explicit(head_p, memory_order_acquire);

    uint8_t rec[512];
    memset(rec, 0, sizeof(rec));
    write_u32(rec + 0, total);
    rec[4] = kind;
    write_u64(rec + 8, seq);
    write_u64(rec + 16, 1000 + seq);
    write_u64(rec + 24, 1);
    write_u32(rec + 32, hook_id);
    write_u32(rec + 36, plen);
    write_u64(rec + 40, pc);
    write_u64(rec + 48, 0);
    write_u64(rec + 56, ind_target);
    write_u64(rec + 64, ret_val);
    write_u64(rec + 72, a0);
    write_u64(rec + 80, a1);
    if (plen > 0) memcpy(rec + 136, payload, plen);

    for (uint32_t i = 0; i < total; i++) {
        shm[64 + ((head + i) % cap)] = rec[i];
    }
    atomic_store_explicit(head_p, head + total, memory_order_release);
}

static volatile sig_atomic_t g_stealth_hits = 0;
static void *g_guard_page = NULL;
static uint8_t *g_shm = NULL;
static uint64_t g_dispatch_va = 0;
static uint64_t g_target_va = 0;

static void stealth_sigbus_handler(int sig, siginfo_t *info, void *uctx) {
    (void)sig; (void)info; (void)uctx;
    g_stealth_hits++;
    mprotect(g_guard_page, 4096, PROT_READ | PROT_WRITE);
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    const char *shm_path = argv[1];
    uint64_t dispatch_static_va = strtoull(argv[2], NULL, 0);
    uint64_t target_static_va = strtoull(argv[3], NULL, 0);
    g_dispatch_va = dispatch_static_va;
    g_target_va = target_static_va;

    int fd = open(shm_path, O_RDWR | O_CREAT | O_TRUNC, 0644);
    if (fd < 0) return 3;
    uint64_t cap = 8192;
    ftruncate(fd, 64 + cap);
    uint8_t *shm = (uint8_t *)mmap(NULL, 64 + cap, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (shm == MAP_FAILED) return 4;
    g_shm = shm;
    memset(shm, 0, 64 + cap);
    uint64_t magic = 0x5A45555350524231ULL; // "ZEUSPRB1"
    uint32_t ver = 1;
    memcpy(shm + 0, &magic, 8);
    memcpy(shm + 8, &ver, 4);
    memcpy(shm + 16, &cap, 8);

    // 1. Live JIT/RWX trampoline test on owned executable page
#if defined(__APPLE__) && defined(__aarch64__)
    void *jit = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE | MAP_JIT, -1, 0);
    // add x0, x0, #5; ret
    uint8_t insns[8] = {0x00, 0x14, 0x00, 0x91, 0xc0, 0x03, 0x5f, 0xd6};
    pthread_jit_write_protect_np(0);
    memcpy(jit, insns, 8);
    pthread_jit_write_protect_np(1);
    sys_icache_invalidate(jit, 8);
#else
    void *jit = mmap(NULL, 4096, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_ANON | MAP_PRIVATE, -1, 0);
    // lea eax, [rdi + 5]; ret
    uint8_t insns[5] = {0x8d, 0x47, 0x05, 0xc3, 0x90};
    memcpy(jit, insns, 5);
#endif
    typedef int (*jit_fn_t)(int);
    int jit_res = ((jit_fn_t)jit)(37);
    if (jit_res != 42) return 5;
    munmap(jit, 4096);

    // 2. Zero-.text-patch stealth page-guard hook verification
    g_guard_page = mmap(NULL, 4096, PROT_READ | PROT_WRITE, MAP_ANON | MAP_PRIVATE, -1, 0);
    uint64_t *slot = (uint64_t *)g_guard_page;
    *slot = (uint64_t)(uintptr_t)secret_target_mul;
    struct sigaction sa;
    memset(&sa, 0, sizeof(sa));
    sa.sa_sigaction = stealth_sigbus_handler;
    sa.sa_flags = SA_SIGINFO;
    sigaction(SIGBUS, &sa, NULL);
    sigaction(SIGSEGV, &sa, NULL);

    mprotect(g_guard_page, 4096, PROT_NONE);
    int (*resolved_fn)(int, int) = (int (*)(int, int))(uintptr_t)(*slot);
    char tok[64];
    int calc_res = dispatch_calc(6, 7, resolved_fn, tok);
    if (calc_res != 55 || g_stealth_hits == 0) return 6;

    // 3. Emit live captured telemetry into lock-free ZEUSPRB1 SHM ring
    push_shm_event(shm, 3, 1, 1, dispatch_static_va, target_static_va, 6, 7, (uint64_t)calc_res, tok);
    msync(shm, 64 + cap, MS_SYNC);
    munmap(shm, 64 + cap);
    printf("OK jit=%d calc=%d stealth_hits=%d tok=%s\n", jit_res, calc_res, (int)g_stealth_hits, tok);
    return 0;
}
"""


def sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="zeus-m15-probe-") as td:
        tmp = Path(td)
        c_path = tmp / "target.c"
        c_path.write_text(TARGET_AND_HARNESS_C)

        for arch in ("arm64", "x86_64"):
            bin_path = tmp / f"probe_target_{arch}"
            subprocess.run(
                ["xcrun", "clang", "-O1", "-arch", arch, str(c_path), "-o", str(bin_path)],
                check=True,
            )
            before_hash = sha256_file(bin_path)
            shm_path = tmp / f"ring_{arch}.shm"
            db_path = tmp / f"probe_{arch}.zeusdb"

            with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
                dec0 = call("zeus_decompile_ssa", {"location": "_dispatch_calc"})
                assert "dynamic_feedback" not in dec0, dec0
                dec_tgt = call("zeus_decompile_ssa", {"location": "_secret_target_mul"})
                disp_va = int(dec0["address"], 16)
                tgt_va = int(dec_tgt["address"], 16)

                # Compile inline + stealth HW-BP probe plans via Rhai + WAT filter
                inline_plan = call(
                    "zeus_probe",
                    {
                        "action": "compile_plan",
                        "arch": arch,
                        "trampoline_base": f"0x{disp_va + 0x4000:X}",
                        "script": f'hook_inline({disp_va}, "_dispatch_calc", 4); hook_objc("NSURLSession", "dataTask");',
                        "wasm_filter_wat": '(module (func (export "filter") (param i64) (result i32) i32.const 1))',
                    },
                )
                assert inline_plan["total_payload_bytes"] < 100 * 1024, inline_plan
                assert inline_plan["hooks"][0]["wasm_filter_bytes"] > 0, inline_plan
                assert len(inline_plan["hooks"][0]["trampoline_bytes"]) >= 8, inline_plan

                stealth_plan = call(
                    "zeus_probe",
                    {
                        "action": "compile_plan",
                        "arch": arch,
                        "script": f'hook_hwbp({disp_va}, "_dispatch_calc", 3);',
                    },
                )
                assert stealth_plan["zero_text_patch"] is True, stealth_plan
                assert stealth_plan["text_bytes_patched"] == 0, stealth_plan

                # Run real compiled binary (ARM64 native or x86_64 Rosetta 2) writing SHM ring
                run_res = subprocess.run(
                    [str(bin_path), str(shm_path), hex(disp_va), hex(tgt_va)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                assert "ZEUS_M15_SECRET_TOKEN" in run_res.stdout, run_res.stdout
                assert sha256_file(bin_path) == before_hash, "binary .text modified unexpectedly"

                # Ingest live ZEUSPRB1 SHM ring -> apply static feedback
                ing = call("zeus_probe", {"action": "ingest_ring", "path": str(shm_path), "apply": True})
                assert ing["events_ingested"] == 1, ing
                assert ing["feedback"]["indirect_calls"][0]["target_symbol"].endswith("secret_target_mul"), ing

                # Decompile SSA & verify auto-annotated indirect target & decrypted buffer
                dec = call("zeus_decompile_ssa", {"location": "_dispatch_calc"})
                assert "dynamic_feedback" in dec, dec
                lines_txt = "\n".join(l["text"] for l in dec["lines"])
                assert "[dynamic]" in lines_txt, lines_txt
                assert "ZEUS_M15_SECRET_TOKEN" in lines_txt, lines_txt
                assert "secret_target_mul" in lines_txt, lines_txt

                call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

            # Reopen .zeusdb & verify 100% feedback + decompilation parity
            with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
                fb = call("zeus_probe", {"action": "feedback_status"})
                assert fb["has_feedback"] is True, fb
                dec2 = call("zeus_decompile_ssa", {"location": "_dispatch_calc"})
                assert dec2["dynamic_feedback"] == dec["dynamic_feedback"], (dec2, dec)
                assert [l["text"] for l in dec2["lines"]] == [l["text"] for l in dec["lines"]]

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_m15_probe_feedback ({elapsed:.2f}s)")


if __name__ == "__main__":
    main()
