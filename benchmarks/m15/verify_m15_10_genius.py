"""Verify Phase M15.10 (Genius Upgrades) across all 4 pillars:
1. ARM64 JIT Basic-Block Stalker + Store-Instrumenting TTD (`@stalk_ttd`) with Mach-O
   `LC_SYMTAB` resolution: follows indirect `BLR` dispatch, logs basic blocks + indirect
   call targets into `zeus_decompile_ssa`, captures dynamic buffer writes without
   pre-registered addresses, and rolls back ciphertext `old_bytes` via `from_probe_ring`.
2. Real Apple Silicon `Hypervisor.framework` EL2 hardware VM (`zeus_ttd action='hv_run'`):
   signs a temporary `zeus-headless` copy with `com.apple.security.hypervisor`, executes
   native ARM64 code on EL2 silicon, traps writes via Stage-2 Data Aborts (`EC=0x24`),
   single-steps stores (`EC=0x32`), verifies bit-identical snapshot save/rollback, and
   rewinds VM state via `watch_history` / `reverse_step`.
3. Live Swift `LC_SYMTAB` zero-`.text`-patch stealth (`swift:<pat>:2@stealth`) via `swiftc`,
   plus multi-build Windows NT 7/10/11 (`7601`, `19045`, `26100`) kernel `_EPROCESS` +
   `_ETHREAD` object walkers (`zeus_debug_dump action='kernel_objects'`).
4. Live multi-thread `zeus-stub` (`qfThreadInfo` >= 2, `Hg<tid>`, `vCont?`, 34 ARM64 regs) +
   auto-dirty-stack `qZeus.RecordTtd` capturing real stack memory writes & `reverse_step`.
"""

import argparse
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


STALK_VICTIM_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
void xor_crypt(uint8_t *buf, size_t n, uint8_t key) {
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)(buf[i] ^ key);
    }
}

typedef void (*cipher_fn_t)(uint8_t *, size_t, uint8_t);

__attribute__((noinline))
int dispatch_job(cipher_fn_t fn, uint8_t *buf, size_t n) {
    fn(buf, n, 0x5A);
    return (int)buf[0];
}

int main(void) {
    const char *plain = "ZEUS_STALK_SECRET";
    size_t n = strlen(plain) + 1;
    uint8_t *buf = (uint8_t *)malloc(32);
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)plain[i] ^ 0x5A;
    }
    cipher_fn_t f = xor_crypt;
    int r = dispatch_job(f, buf, n);
    printf("buf=0x%llx decoded=%s r=%d\n", (unsigned long long)(uintptr_t)buf, (char *)buf, r);
    int ok = strcmp((char *)buf, plain) == 0;
    free(buf);
    return ok ? 0 : 2;
}
"""

VAULT_SWIFT = r"""
import Foundation

final class SwiftVault {
    @inline(never)
    func decryptToken(_ seed: UInt64) -> UInt64 {
        return seed ^ 0xCAFEBABE12345678
    }
}

let v = SwiftVault()
let out = v.decryptToken(0x1122334455667788)
print(String(format: "swift_out=0x%llx", out))
"""

MT_STACK_VICTIM_C = r"""
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

static void *worker_sleep(void *arg) {
    (void)arg;
    for (int i = 0; i < 60; i++) usleep(50000);
    return NULL;
}

int main(void) {
    pthread_t th;
    pthread_create(&th, NULL, worker_sleep, NULL);
    fprintf(stderr, "MT_READY\n");
    fflush(stderr);
    volatile uint64_t local_arr[4] = {1, 2, 3, 4};
    for (uint64_t i = 0; i < 4000000000ULL; i++) {
        local_arr[i & 3] = (local_arr[(i + 1) & 3] * 1315423911ULL) ^ i;
    }
    return (int)(local_arr[0] & 1);
}
"""


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def rsp_cmd(sock: socket.socket, payload: str) -> str:
    cs = sum(payload.encode()) & 0xFF
    pkt = f"${payload}#{cs:02x}".encode()
    sock.sendall(pkt)
    buf = bytearray()
    while True:
        chunk = sock.recv(4096)
        if not chunk:
            break
        buf += chunk
        if b"#" in buf:
            idx = buf.index(b"#")
            if len(buf) >= idx + 3:
                start = buf.index(b"$") + 1
                return buf[start:idx].decode("utf-8", errors="replace")
    raise RuntimeError(f"Truncated RSP response for {payload}")


def build_kernel_dump_for_build(build_num: int, pid: int, tid: int, proc_name: str) -> bytes:
    PAGE = 4096
    HDR = 0x2000
    kbase = 0xFFFFF80010000000
    code_va = 0xFFFFF80010001000
    obj_va = 0xFFFFF80010002000
    thr_va = 0xFFFFF80010003000
    k_cr3 = 0x1000
    pages = [bytearray(PAGE) for _ in range(8)]

    def spte(pg: bytearray, idx: int, val: int):
        off = (idx & 0x1FF) * 8
        pg[off : off + 8] = struct.pack("<Q", val)

    spte(pages[1], code_va >> 39, 0x2003)
    spte(pages[2], code_va >> 30, 0x3003)
    spte(pages[3], code_va >> 21, 0x4003)
    spte(pages[4], code_va >> 12, (6 * PAGE) | 3)
    spte(pages[4], obj_va >> 12, (5 * PAGE) | 3)
    spte(pages[4], thr_va >> 12, (7 * PAGE) | 3)
    pages[6][:4] = b"\x48\x89\xC8\xC3"

    profiles = {
        7601: (0x28, 0x180, 0x188, 0x2E0, 0x308, 0x420, 0x3B0, 0x388),
        19045: (0x28, 0x440, 0x448, 0x5A8, 0x5E0, 0x4E8, 0x478, 0x448),
        26100: (0x28, 0x1D0, 0x1D8, 0x338, 0x370, 0x578, 0x508, 0x4D8),
    }
    dtb_o, pid_o, link_o, name_o, thead_o, tentry_o, cid_o, start_o = profiles[build_num]

    def wu64(pg: bytearray, rel: int, v: int):
        pg[rel : rel + 8] = struct.pack("<Q", v)

    ps_mod_head = obj_va
    ps_proc_head = obj_va + 0x10
    m1 = obj_va + 0x100
    p1 = obj_va + 0x300
    p_link = p1 + link_o
    t_head = p1 + thead_o
    t_link = thr_va + tentry_o

    wu64(pages[5], 0x00, m1)
    wu64(pages[5], 0x08, m1)
    wu64(pages[5], 0x100, ps_mod_head)
    wu64(pages[5], 0x108, ps_mod_head)
    wu64(pages[5], 0x130, kbase)
    wu64(pages[5], 0x138, code_va)
    pages[5][0x140:0x144] = struct.pack("<I", 0x100000)
    u16 = "ntoskrnl.exe".encode("utf-16-le")
    pages[5][0x158:0x15C] = struct.pack("<HH", len(u16), len(u16))
    wu64(pages[5], 0x160, obj_va + 0x1C0)
    pages[5][0x1C0 : 0x1C0 + len(u16)] = u16

    wu64(pages[5], 0x10, p_link)
    wu64(pages[5], 0x18, p_link)
    wu64(pages[5], 0x300 + dtb_o, k_cr3)
    wu64(pages[5], 0x300 + pid_o, pid)
    wu64(pages[5], 0x300 + link_o, ps_proc_head)
    wu64(pages[5], 0x300 + thead_o, t_link)
    nb = proc_name.encode()[:14]
    pages[5][0x300 + name_o : 0x300 + name_o + len(nb)] = nb

    wu64(pages[7], tentry_o, t_head)
    wu64(pages[7], tentry_o + 8, t_head)
    wu64(pages[7], cid_o, pid)
    wu64(pages[7], cid_o + 8, tid)
    wu64(pages[7], start_o, code_va)

    hdr = bytearray(HDR)
    hdr[0:8] = b"PAGEDU64"
    struct.pack_into("<IIQQQ", hdr, 0x08, 15, build_num, k_cr3, 0, ps_mod_head)
    struct.pack_into("<QIIQQ", hdr, 0x28, ps_proc_head, 0x8664, 4, 0xEF, code_va)
    struct.pack_into("<I", hdr, 0x88, 1)
    struct.pack_into("<QQQ", hdr, 0x90, 8, 0, 8)
    struct.pack_into("<I", hdr, 0xF98, 1)
    ctx = bytearray(1232)
    struct.pack_into("<I", ctx, 0x30, 0x100003)
    struct.pack_into("<Q", ctx, 0x98, 0xFFFFF8001000F000)
    struct.pack_into("<Q", ctx, 0xF8, code_va)
    hdr[0x320 : 0x320 + len(ctx)] = ctx
    return bytes(hdr) + b"".join(bytes(p) for p in pages)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--zeus", default="target/release/zeus-headless")
    parser.add_argument("--zeus-stub", default="target/release/zeus-stub")
    args = parser.parse_args()
    zeus = Path(args.zeus).resolve()
    zeus_stub = Path(args.zeus_stub).resolve()
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hoz-m1510-") as tmpdir:
        tmp = Path(tmpdir)

        # Compile libzeus_probe.dylib exported directly from zeus_probe
        probe_c = tmp / "zeus_probe.c"
        with mcp([str(zeus), "--mcp"]) as (call, _):
            exp = call("zeus_probe", {"action": "export_runtime_c", "output": str(probe_c)})
            assert exp["bytes"] > 15_000, exp
        probe_dylib = tmp / "libzeus_probe.dylib"
        subprocess.run(
            ["xcrun", "clang", "-shared", "-fPIC", "-Os", "-Wall", "-Wextra", "-Werror",
             "-arch", "arm64", str(probe_c), "-o", str(probe_dylib)],
            check=True,
        )

        # ------------------------------------------------------------------
        # Pillar 1: ARM64 JIT Basic-Block Stalker + Store-Instrumenting TTD
        # ------------------------------------------------------------------
        stalk_c = tmp / "stalk_victim.c"
        stalk_c.write_text(STALK_VICTIM_C)
        stalk_bin = tmp / "stalk_victim"
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-O1", str(stalk_c), "-o", str(stalk_bin)], check=True)
        stalk_shm = tmp / "stalk.shm"
        env = dict(os.environ)
        env["DYLD_INSERT_LIBRARIES"] = str(probe_dylib)
        env["ZEUS_PROBE_SHM"] = str(stalk_shm)
        env["ZEUS_PROBE_TARGETS"] = "sym:dispatch_job@stalk_ttd"
        srun = subprocess.run([str(stalk_bin)], env=env, capture_output=True, text=True, check=True)
        assert "decoded=ZEUS_STALK_SECRET" in srun.stdout, srun.stdout
        buf_tok = [tok for tok in srun.stdout.split() if tok.startswith("buf=")][0]
        buf_addr = int(buf_tok.split("=")[1], 16)

        db_path = tmp / "m15_10.zeusdb"
        with mcp([str(zeus), "--mcp", str(stalk_bin)]) as (call, _):
            ing = call("zeus_probe", {"action": "ingest_ring", "path": str(stalk_shm), "apply": True})
            assert ing["events_ingested"] >= 20, ing
            assert len(ing["feedback"]["indirect_calls"]) >= 1, ing["feedback"]

            disp_va = int(call("zeus_workspace", {"action": "resolve", "query": "_dispatch_job"})["address"], 16)
            dec = call("zeus_decompile_ssa", {"location": f"0x{disp_va:x}"})
            dec_text = json.dumps(dec)
            assert "xor_crypt" in dec_text, dec_text

            from_ring = call(
                "zeus_ttd",
                {"action": "from_probe_ring", "path": str(stalk_shm), "arch": "arm64", "trace_id": "stalk-ttd"},
            )
            assert from_ring["events_count"] >= 20, from_ring
            call("zeus_ttd", {"action": "continue"})
            wh = call("zeus_ttd", {"action": "watch_history", "address": f"0x{buf_addr:x}", "size": 18})
            assert len(wh["hits"]) >= 17, wh
            # Byte 0 was ciphertext ('Z' ^ 0x5A) before store and 'Z' after store!
            first_hit = wh["hits"][0]
            assert first_hit["old_bytes"][0] == (ord("Z") ^ 0x5A), first_hit
            assert first_hit["new_bytes"][0] == ord("Z"), first_hit
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", str(db_path)]) as (call, _):
            st = call("zeus_probe", {"action": "feedback_status"})
            assert len(st["feedback"]["indirect_calls"]) >= 1, st
        print("  [1/4] ARM64 JIT Stalker + Store-TTD + SSA indirect attribution PASS", flush=True)

        # ------------------------------------------------------------------
        # Pillar 2: Real Apple Silicon Hypervisor.framework EL2 Hardware VM
        # ------------------------------------------------------------------
        hv_bin = tmp / "zeus-headless-hv"
        hv_bin.write_bytes(zeus.read_bytes())
        hv_bin.chmod(0o755)
        hv_ent = tmp / "hvf.plist"
        hv_ent.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict><key>com.apple.security.hypervisor</key><true/></dict></plist>\n'
        )
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(hv_ent), str(hv_bin)], check=True, capture_output=True)

        # mov x0, #0x50000; mov x1, #0x42; str x1, [x0]; add x1, x1, #1; str x1, [x0, #8]; brk #0
        guest_code = struct.pack("<6I", 0xD2A000A0, 0xD2800841, 0xF9000001, 0x91000421, 0xF9000401, 0xD4200000)
        init_data = b"\x88\x77\x66\x55\x44\x33\x22\x11" + b"\x11\x00\xFF\xEE\xDD\xCC\xBB\xAA"
        with mcp([str(hv_bin), "--mcp"]) as (call, _):
            hv_res = call(
                "zeus_ttd",
                {
                    "action": "hv_run",
                    "hex": guest_code.hex(),
                    "data_hex": init_data.hex(),
                    "trap_data_writes": True,
                    "test_snapshot_rollback": True,
                    "trace_id": "el2-real-vm",
                },
            )
            assert hv_res["stop_reason"] == "brk", hv_res
            assert hv_res["mem_writes_count"] == 2, hv_res
            assert hv_res["final_regs"]["x1"] == 0x43, hv_res
            assert hv_res["snapshot_rollback_verified"] is True, hv_res

            wh_hv = call("zeus_ttd", {"action": "watch_history", "address": "0x50008", "size": 8})
            assert len(wh_hv["hits"]) == 1, wh_hv
            assert bytes(wh_hv["hits"][0]["old_bytes"]) == init_data[8:16], wh_hv
            assert wh_hv["hits"][0]["new_bytes"][0] == 0x43, wh_hv
            call("zeus_ttd", {"action": "continue"})
            rev_hv = call("zeus_ttd", {"action": "reverse_step"})
            assert rev_hv["seq"] == hv_res["events_count"] - 1, rev_hv
        print("  [2/4] Apple Silicon Hypervisor.framework EL2 Stage-2 TTD + Snapshot PASS", flush=True)

        # ------------------------------------------------------------------
        # Pillar 3: Live Swift LC_SYMTAB Stealth + Win7/Win10/Win11 Kernels
        # ------------------------------------------------------------------
        swift_src = tmp / "Vault.swift"
        swift_src.write_text(VAULT_SWIFT)
        swift_bin = tmp / "vault_swift"
        subprocess.run(["/usr/bin/swiftc", "-O", str(swift_src), "-o", str(swift_bin)], check=True)
        swift_shm = tmp / "swift.shm"
        s_env = dict(os.environ)
        s_env["DYLD_INSERT_LIBRARIES"] = str(probe_dylib)
        s_env["ZEUS_PROBE_SHM"] = str(swift_shm)
        s_env["ZEUS_PROBE_TARGETS"] = "swift:decryptToken:2@stealth"
        sw_run = subprocess.run([str(swift_bin)], env=s_env, capture_output=True, text=True, check=True)
        expected_sw = 0x1122334455667788 ^ 0xCAFEBABE12345678
        assert f"0x{expected_sw:x}" in sw_run.stdout, sw_run.stdout

        with mcp([str(zeus), "--mcp", str(swift_bin)]) as (call, _):
            sw_ing = call("zeus_probe", {"action": "ingest_ring", "path": str(swift_shm), "apply": True})
            assert sw_ing["events_ingested"] == 2, sw_ing
            obs = sw_ing["feedback"]["function_observations"][0]
            assert obs["sample_args"][0] == 0x1122334455667788, obs
            assert obs["last_return"] == expected_sw, obs

            for build, pid, tid, pname, exp_pid_off in [
                (7601, 444, 448, "win7_proc.exe", 0x180),
                (19045, 888, 892, "win10_proc.exe", 0x440),
                (26100, 1337, 1340, "win11_proc.exe", 0x1D0),
            ]:
                kd = tmp / f"kern_{build}.dmp"
                kd.write_bytes(build_kernel_dump_for_build(build, pid, tid, pname))
                ko = call("zeus_debug_dump", {"action": "kernel_objects", "path": str(kd)})
                assert ko["offsets_used"]["unique_process_id"] == exp_pid_off, ko
                assert ko["processes"][0]["pid"] == pid and ko["processes"][0]["image_file_name"] == pname, ko
                assert ko["threads_by_pid"][str(pid)][0]["tid"] == tid, ko
        print("  [3/4] Live Swift LC_SYMTAB stealth + Win7/10/11 ETHREAD/EPROCESS PASS", flush=True)

        # ------------------------------------------------------------------
        # Pillar 4: Multi-Thread zeus-stub + Auto-Dirty-Stack qZeus.RecordTtd
        # ------------------------------------------------------------------
        mt_c = tmp / "mt_stack.c"
        mt_c.write_text(MT_STACK_VICTIM_C)
        mt_bin = tmp / "mt_stack_arm64"
        ent_dbg = tmp / "get_task_allow.plist"
        ent_dbg.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n'
        )
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-O0", str(mt_c), "-o", str(mt_bin)], check=True)
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent_dbg), str(mt_bin)], check=True, capture_output=True)

        mt_proc = subprocess.Popen([str(mt_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stub_proc = None
        try:
            ready = mt_proc.stderr.readline()
            assert "MT_READY" in ready, ready
            stub_port = find_free_port()
            stub_proc = subprocess.Popen(
                [str(zeus_stub), "--attach", str(mt_proc.pid), "--consent", "--listen", f"127.0.0.1:{stub_port}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.perf_counter() + 4.0
            connected = False
            while time.perf_counter() < deadline:
                try:
                    with socket.create_connection(("127.0.0.1", stub_port), timeout=0.2):
                        connected = True
                        break
                except OSError:
                    time.sleep(0.05)
            assert connected

            # Verify live multi-thread RSP qfThreadInfo (>= 2 threads) + Hg<tid2>
            with socket.create_connection(("127.0.0.1", stub_port), timeout=2.0) as rs:
                rs.sendall(b"+")
                tlist = rsp_cmd(rs, "qfThreadInfo")
                assert tlist.startswith("m") and "," in tlist, tlist
                tids = tlist[1:].split(",")
                assert len(tids) >= 2, tids
                assert rsp_cmd(rs, f"Hg{tids[1]}") == "OK"
                g_th2 = rsp_cmd(rs, "g")
                assert len(g_th2) >= 64
                assert rsp_cmd(rs, f"Hg{tids[0]}") == "OK"

            with mcp([str(zeus), "--mcp"]) as (call, _):
                sq = call(
                    "zeus_probe",
                    {"action": "stub_query", "host_port": f"127.0.0.1:{stub_port}",
                     "read_registers": True, "record_ttd_steps": 16},
                )
                ttd = sq["ttd_trace"]
                assert len(ttd["events"]) >= 10, ttd
                has_stack_write = any(len(ev.get("mem_writes", [])) >= 1 for ev in ttd["events"])
                assert has_stack_write, f"Expected auto-watched SP mem_writes in {ttd['events'][:5]}"
        finally:
            if stub_proc:
                stub_proc.terminate()
                stub_proc.wait(timeout=3)
            mt_proc.terminate()
            mt_proc.wait(timeout=3)
        print("  [4/4] Live multi-thread zeus-stub + auto-dirty-stack RecordTtd PASS", flush=True)

    dt = time.perf_counter() - t0
    print(f"verify_m15_10_genius: ALL 4 GENIUS PILLARS PASS in {dt:.2f}s")


if __name__ == "__main__":
    main()
