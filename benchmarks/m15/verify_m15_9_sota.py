"""Verify Phase M15.9 SOTA suite across all 4 capability upgrades:
1. Multi-threaded recursive zero-.text-patch stealth (`ARM_DEBUG_STATE64` + TLS shadow return
   stack + `<pthread/introspection.h>` worker auto-arming), live Objective-C IMP interception
   (`objc:VaultBox:decryptToken:`), `from_probe_ring` TTD reconstruction, and `.zeusdb` parity.
2. Live full-register `zeus-stub` (34 ARM64 regs) + live hardware single-step `qZeus.RecordTtd`
   against a running user-mode target + `TimeTravelSession` `reverse_step` rollback.
3. Expanded Intel PT SDM packets (`CYC`, `MTC`, `TMA`, `PIP`, `VMCS`, `MODE.TSX`, `PTW`) and
   multi-CPU `perf.data` (`PERFILE2`) sideband (`FORK`, `EXIT`, `SWITCH_CPU_WIDE`) + per-CPU demux.
4. OpenSSL-verified Microsoft KDNet `ms_cbc` (control resync + AES-256-CBC + HMAC-SHA256) and
   Windows kernel `PsLoadedModuleList` / `PsActiveProcessHead` object walkers + cross-process CR3 read.
"""

import argparse
import ctypes
import hashlib
import hmac
import json
import os
from pathlib import Path
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


LIBCRYPTO = ctypes.CDLL("/opt/homebrew/lib/libcrypto.dylib")
LIBCRYPTO.EVP_CIPHER_CTX_new.restype = ctypes.c_void_p
LIBCRYPTO.EVP_CIPHER_CTX_free.argtypes = [ctypes.c_void_p]
LIBCRYPTO.EVP_aes_256_cbc.restype = ctypes.c_void_p
LIBCRYPTO.EVP_EncryptInit_ex.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
]
LIBCRYPTO.EVP_DecryptInit_ex.argtypes = [
    ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_char_p, ctypes.c_char_p
]
LIBCRYPTO.EVP_EncryptUpdate.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
]
LIBCRYPTO.EVP_DecryptUpdate.argtypes = [
    ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int), ctypes.c_char_p, ctypes.c_int
]
LIBCRYPTO.EVP_EncryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]
LIBCRYPTO.EVP_DecryptFinal_ex.argtypes = [ctypes.c_void_p, ctypes.c_char_p, ctypes.POINTER(ctypes.c_int)]


OBJC_MT_VICTIM_M = r"""
#import <Foundation/Foundation.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>

@interface VaultBox : NSObject
- (uint64_t)decryptToken:(uint64_t)seed;
@end

@implementation VaultBox
- (uint64_t)decryptToken:(uint64_t)seed {
    return seed * 0x1337ULL + 0xBEEFULL;
}
@end

__attribute__((noinline))
uint64_t work_rec(int depth, uint64_t acc) {
    if (depth <= 0) {
        return acc;
    }
    return work_rec(depth - 1, acc * 3ULL + 7ULL);
}

static uint64_t fnv1a_bytes(const void *ptr, size_t n) {
    const uint8_t *p = (const uint8_t *)ptr;
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < n; i++) {
        h ^= p[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static void *worker_fn(void *arg) {
    uint64_t seed = (uint64_t)(uintptr_t)arg;
    uint64_t out = work_rec(3, seed);
    return (void *)(uintptr_t)out;
}

int main(void) {
    @autoreleasepool {
        const uint8_t *fn_ptr = (const uint8_t *)(uintptr_t)work_rec;
        uint64_t pre = fnv1a_bytes(fn_ptr, 16);

        VaultBox *box = [[VaultBox alloc] init];
        uint64_t obj_ret = [box decryptToken:0x42ULL];

        pthread_t th[4];
        uint64_t seeds[4] = {10, 20, 30, 40};
        for (int i = 0; i < 4; i++) {
            pthread_create(&th[i], NULL, worker_fn, (void *)(uintptr_t)seeds[i]);
        }
        uint64_t sum = 0;
        for (int i = 0; i < 4; i++) {
            void *ret = NULL;
            pthread_join(th[i], &ret);
            sum += (uint64_t)(uintptr_t)ret;
        }
        uint64_t post = fnv1a_bytes(fn_ptr, 16);
        int text_intact = (pre == post) ? 1 : 0;
        printf("obj_ret=%llu worker_sum=%llu text_intact=%d\n",
               (unsigned long long)obj_ret, (unsigned long long)sum, text_intact);
        if (!text_intact || obj_ret != (0x42ULL * 0x1337ULL + 0xBEEFULL)) {
            return 2;
        }
    }
    return 0;
}
"""

SPIN_VICTIM_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>

volatile uint64_t g_acc = 1;

int main(void) {
    fprintf(stderr, "SPIN_READY\n");
    fflush(stderr);
    for (uint64_t i = 0; i < 4000000000ULL; i++) {
        g_acc = (g_acc * 1103515245ULL + 12345ULL) ^ i;
    }
    return (int)(g_acc & 1);
}
"""


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def openssl_cbc_encrypt(key: bytes, iv: bytes, pt: bytes) -> bytes:
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    try:
        assert LIBCRYPTO.EVP_EncryptInit_ex(ctx, LIBCRYPTO.EVP_aes_256_cbc(), None, key, iv) == 1
        out = ctypes.create_string_buffer(len(pt) + 32)
        outl1 = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_EncryptUpdate(ctx, out, ctypes.byref(outl1), pt, len(pt)) == 1
        fin = ctypes.create_string_buffer(32)
        outl2 = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_EncryptFinal_ex(ctx, fin, ctypes.byref(outl2)) == 1
        return out.raw[: outl1.value] + fin.raw[: outl2.value]
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def openssl_cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    try:
        assert LIBCRYPTO.EVP_DecryptInit_ex(ctx, LIBCRYPTO.EVP_aes_256_cbc(), None, key, iv) == 1
        out = ctypes.create_string_buffer(len(ct) + 32)
        outl1 = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_DecryptUpdate(ctx, out, ctypes.byref(outl1), ct, len(ct)) == 1
        fin = ctypes.create_string_buffer(32)
        outl2 = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_DecryptFinal_ex(ctx, fin, ctypes.byref(outl2)) == 1
        return out.raw[: outl1.value] + fin.raw[: outl2.value]
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def ms_kdnet_key_from_base36(spec: str) -> bytes:
    return b"".join(struct.pack("<Q", int(p, 36)) for p in spec.split("."))


def start_kdnet_ms_cbc_server(key_bytes: bytes):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    sock.settimeout(0.2)
    port = sock.getsockname()[1]
    stop = threading.Event()
    saw = {"control_resync": 0, "data": 0}

    def run():
        while not stop.is_set():
            try:
                data, peer = sock.recvfrom(16384)
            except TimeoutError:
                continue
            if len(data) < 11 + 16 + 16 + 16 or data[:4] != b"KNDT":
                continue
            hdr = data[:11]
            iv = data[11:27]
            ct = data[27:-16]
            tag = data[-16:]
            expected = hmac.new(key_bytes, data[:-16], hashlib.sha256).digest()[:16]
            assert hmac.compare_digest(tag, expected), "KDNet MS-CBC HMAC mismatch"
            plain = openssl_cbc_decrypt(key_bytes, iv, ct)
            _ver_flag, _flags, body_len = struct.unpack("<HHI", plain[:8])
            body = plain[8 : 8 + body_len]
            api = struct.unpack("<I", body[0:4])[0]
            seq_no = struct.unpack("<I", hdr[7:11])[0]
            pkt_type = hdr[5]
            if pkt_type == 1:
                saw["control_resync"] += 1
                resp_body = struct.pack("<IHHIIQII24s", api, 6, 0, 0, 0, 0, 0, 0, b"\x00" * 24)
            else:
                saw["data"] += 1
                payload = b""
                if api == 0x3146:  # GetVersion
                    payload = struct.pack("<II", 10, 26100)
                elif api == 0x3130:  # ReadVirtualMemory
                    payload = b"M159_MS_CBC_OK"
                resp_body = struct.pack("<IHHIIQII24s", api, 6, 0, 0, 0, 0, len(payload), len(payload), b"\x00" * 24) + payload

            resp_hdr = struct.pack("<IBBBI", 0x54444E4B, 2, pkt_type, 1, seq_no)
            resp_iv = b"\x5A" * 16
            resp_plain = struct.pack("<HHI", 2, 0, len(resp_body)) + resp_body
            resp_ct = openssl_cbc_encrypt(key_bytes, resp_iv, resp_plain)
            resp_mac = hmac.new(key_bytes, resp_hdr + resp_iv + resp_ct, hashlib.sha256).digest()[:16]
            sock.sendto(resp_hdr + resp_iv + resp_ct + resp_mac, peer)
        sock.close()

    thr = threading.Thread(target=run, daemon=True)
    thr.start()
    return port, stop, thr, saw


def encode_pt_sdm_stream(entry_pc: int, ind_target: int) -> bytes:
    buf = bytearray()
    buf += b"\x02\x82" * 8  # PSB
    buf += b"\x02\x23"      # PSBEND
    buf += bytes([0x03 | (0x12 << 3)])  # CYC val=0x12
    buf += b"\x59\x33"                  # MTC ctc=0x33
    buf += b"\x02\x73\x05\x00\x00\x20\x01"  # TMA
    pip_raw = (0x0000001234560000 >> 4) | 1
    buf += b"\x02\x43" + pip_raw.to_bytes(6, "little")  # PIP
    buf += b"\x02\xC8" + (0x0000ABCDEF000000 >> 12).to_bytes(5, "little")  # VMCS
    buf += b"\x99\x21"      # MODE.TSX
    buf += b"\x02\x92" + struct.pack("<I", 0xCAFEBABE)  # PTW 4B + FUP
    buf += b"\x99\x01"      # MODE.Exec 64-bit
    buf += bytes([0xD1]) + struct.pack("<Q", entry_pc)  # TIP.PGE
    buf += b"\x04"          # TNT-8 stop-bit only (0 conditional branches)
    buf += bytes([0xCD]) + struct.pack("<Q", ind_target)  # TIP
    buf += bytes([0xDD]) + struct.pack("<Q", ind_target)  # FUP
    return bytes(buf)


def build_multicpu_perf_data(path_str: str, base_va: int, aux0: bytes, aux1: bytes) -> bytes:
    sec = bytearray()
    name = path_str.encode() + b"\x00"
    while len(name) % 8 != 0:
        name += b"\x00"
    sec += struct.pack("<IHHIIQQQ32s", 10, 2, 72 + len(name), 100, 101, base_va, 0x10000, 0, b"\x00" * 32) + name
    sec += struct.pack("<IHHIIIIQ", 7, 0, 32, 100, 1, 102, 101, 1000)   # FORK
    sec += struct.pack("<IHHII", 15, 0x2000, 16, 200, 201)               # SWITCH_CPU_WIDE (out)
    sec += struct.pack("<IHHIIIIQ", 4, 0, 32, 200, 1, 201, 200, 2000)   # EXIT
    for idx, (cpu, tid, aux) in enumerate([(0, 101, aux0), (1, 102, aux1)]):
        sec += struct.pack("<IHHQQQIIII", 11, 0, 48, len(aux), 0, idx + 1, idx, tid, cpu, 0) + aux
    hdr = bytearray(104)
    hdr[0:8] = b"PERFILE2"
    hdr[8:16] = struct.pack("<Q", 104)
    hdr[16:24] = struct.pack("<Q", 128)
    hdr[40:48] = struct.pack("<Q", 104)
    hdr[48:56] = struct.pack("<Q", len(sec))
    return bytes(hdr) + bytes(sec)


def build_kernel_objects_dump(user_pid: int, proc_name: str, user_va: int, secret: bytes) -> tuple[bytes, int]:
    PAGE = 4096
    HDR = 0x2000
    kbase = 0xFFFFF80010000000
    code_va = 0xFFFFF80010001000
    obj_va = 0xFFFFF80010002000
    k_cr3 = 0x1000
    u_cr3 = 0x6000
    pages = [bytearray(PAGE) for _ in range(12)]

    def spte(pg: bytearray, idx: int, val: int):
        off = (idx & 0x1FF) * 8
        pg[off : off + 8] = struct.pack("<Q", val)

    spte(pages[1], code_va >> 39, 0x2003)
    spte(pages[2], code_va >> 30, 0x3003)
    spte(pages[3], code_va >> 21, 0x4003)
    spte(pages[4], code_va >> 12, (11 * PAGE) | 3)
    spte(pages[4], obj_va >> 12, (5 * PAGE) | 3)
    pages[11][:4] = b"\x48\x89\xC8\xC3"

    spte(pages[6], user_va >> 39, 0x7003)
    spte(pages[7], user_va >> 30, 0x8003)
    spte(pages[8], user_va >> 21, 0x9003)
    spte(pages[9], user_va >> 12, (10 * PAGE) | 3)
    pages[10][: len(secret)] = secret

    def wu64(rel: int, v: int):
        pages[5][rel : rel + 8] = struct.pack("<Q", v)

    def wu32(rel: int, v: int):
        pages[5][rel : rel + 4] = struct.pack("<I", v)

    def wuni(srel: int, txrel: int, s: str):
        u16 = s.encode("utf-16-le")
        pages[5][srel : srel + 4] = struct.pack("<HH", len(u16), len(u16))
        wu64(srel + 8, obj_va + txrel)
        pages[5][txrel : txrel + len(u16)] = u16

    ps_mod_head = obj_va
    ps_proc_head = obj_va + 0x10
    m1 = obj_va + 0x100
    m2 = obj_va + 0x200
    p1 = obj_va + 0x300
    p2 = obj_va + 0x900

    wu64(0x00, m1)
    wu64(0x08, m2)
    wu64(0x100, m2)
    wu64(0x108, ps_mod_head)
    wu64(0x130, kbase)
    wu64(0x138, kbase + 0x1000)
    wu32(0x140, 0x120000)
    wuni(0x148, 0x170, "\\SystemRoot\\system32\\ntoskrnl.exe")
    wuni(0x158, 0x1C0, "ntoskrnl.exe")

    wu64(0x200, ps_mod_head)
    wu64(0x208, m1)
    wu64(0x230, kbase + 0x300000)
    wu64(0x238, kbase + 0x301000)
    wu32(0x240, 0x60000)
    wuni(0x248, 0x270, "\\SystemRoot\\system32\\ci.dll")
    wuni(0x258, 0x2C0, "ci.dll")

    link1 = p1 + 0x448
    link2 = p2 + 0x448
    wu64(0x10, link1)
    wu64(0x18, link2)
    wu64(0x300 + 0x28, k_cr3)
    wu64(0x300 + 0x440, 4)
    wu64(0x300 + 0x448, link2)
    pages[5][0x300 + 0x5A8 : 0x300 + 0x5A8 + 6] = b"System"

    wu64(0x900 + 0x28, u_cr3)
    wu64(0x900 + 0x440, user_pid)
    wu64(0x900 + 0x448, ps_proc_head)
    nb = proc_name.encode()[:14]
    pages[5][0x900 + 0x5A8 : 0x900 + 0x5A8 + len(nb)] = nb

    hdr = bytearray(HDR)
    hdr[0:8] = b"PAGEDU64"
    struct.pack_into("<IIQQQ", hdr, 0x08, 15, 26100, k_cr3, 0, ps_mod_head)
    struct.pack_into("<QIIQQ", hdr, 0x28, ps_proc_head, 0x8664, 4, 0xEF, code_va)
    struct.pack_into("<I", hdr, 0x88, 1)
    struct.pack_into("<QQQ", hdr, 0x90, 12, 0, 12)
    struct.pack_into("<I", hdr, 0xF98, 1)
    ctx = bytearray(1232)
    struct.pack_into("<I", ctx, 0x30, 0x100003)
    struct.pack_into("<Q", ctx, 0x98, 0xFFFFF8001000F000)
    struct.pack_into("<Q", ctx, 0xF8, code_va)
    hdr[0x320 : 0x320 + len(ctx)] = ctx
    return bytes(hdr) + b"".join(bytes(p) for p in pages), u_cr3


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--zeus", default="target/release/zeus-headless")
    parser.add_argument("--zeus-stub", default="target/release/zeus-stub")
    args = parser.parse_args()
    zeus = Path(args.zeus).resolve()
    zeus_stub = Path(args.zeus_stub).resolve()
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="hoz-m159-") as tmpdir:
        tmp = Path(tmpdir)

        # 1. Multi-threaded recursive zero-.text-patch stealth + worker threads + live ObjC + from_probe_ring
        probe_c = tmp / "zeus_probe.c"
        with mcp([str(zeus), "--mcp"]) as (call, _):
            exp = call("zeus_probe", {"action": "export_runtime_c", "output": str(probe_c)})
            assert exp["bytes"] > 10_000, exp

        probe_dylib = tmp / "libzeus_probe.dylib"
        subprocess.run(
            ["xcrun", "clang", "-shared", "-fPIC", "-Os", "-Wall", "-Wextra", "-Werror",
             "-arch", "arm64", str(probe_c), "-o", str(probe_dylib)],
            check=True,
        )

        victim_m = tmp / "objc_mt.m"
        victim_m.write_text(OBJC_MT_VICTIM_M)
        victim_bin = tmp / "objc_mt_arm64"
        subprocess.run(
            ["xcrun", "clang", "-x", "objective-c", "-fobjc-arc", "-arch", "arm64", "-O1",
             str(victim_m), "-framework", "Foundation", "-o", str(victim_bin)],
            check=True,
        )

        with mcp([str(zeus), "--mcp", str(victim_bin)]) as (call, _):
            work_va = int(call("zeus_workspace", {"action": "resolve", "query": "_work_rec"})["address"], 16)

        shm_ring = tmp / "mt_objc.shm"
        env = dict(os.environ)
        env["DYLD_INSERT_LIBRARIES"] = str(probe_dylib)
        env["ZEUS_PROBE_SHM"] = str(shm_ring)
        env["ZEUS_PROBE_TARGETS"] = f"0x{work_va:x}:2@stealth,objc:VaultBox:decryptToken::3@stealth"
        run = subprocess.run([str(victim_bin)], env=env, capture_output=True, text=True, check=True)
        assert "text_intact=1" in run.stdout, run.stdout

        db_path = tmp / "m15_9.zeusdb"
        with mcp([str(zeus), "--mcp", str(victim_bin)]) as (call, _):
            ing = call("zeus_probe", {"action": "ingest_ring", "path": str(shm_ring), "apply": True})
            assert ing["events_ingested"] >= 10, ing

            ttd_ring = call(
                "zeus_ttd",
                {"action": "from_probe_ring", "path": str(shm_ring), "arch": "arm64",
                 "trace_id": "mt-objc-ring", "apply_feedback": True},
            )
            assert ttd_ring["events_count"] >= 10, ttd_ring
            cont = call("zeus_ttd", {"action": "continue"})
            assert cont["seq"] == ttd_ring["events_count"], cont
            rev = call("zeus_ttd", {"action": "reverse_step"})
            assert rev["seq"] == ttd_ring["events_count"] - 1, rev

            # Check distinct tids + ObjC Enter arg (seed=0x42 in x2) & Leave ret_val
            ring_data = call("zeus_ttd", {"action": "seek", "seq": 2})
            assert ring_data["seq"] == 2, ring_data
            save_res = call("zeus_workspace", {"action": "save_project", "output": str(db_path)})
            assert save_res.get("saved") or Path(db_path).exists(), save_res

        with mcp([str(zeus), "--mcp", str(db_path)]) as (call, _):
            st_reopen = call("zeus_probe", {"action": "feedback_status"})
            assert st_reopen["feedback"]["hook_events_total"] >= 10, st_reopen

        # Verify distinct tids directly in ring binary via python header/record check & ObjC value match
        ring_raw = shm_ring.read_bytes()
        assert ring_raw[:8] == b"ZEUSPRB1"[::-1] or struct.unpack("<Q", ring_raw[:8])[0] == 0x5A45555350524231
        # Collect tids & events cleanly from a fresh ring load
        ring_evs = []
        off = 64
        write_head = struct.unpack("<Q", ring_raw[24:32])[0]
        while off + 136 <= 64 + write_head:
            rec = ring_raw[off : off + 136]
            tlen = struct.unpack("<I", rec[0:4])[0]
            if tlen < 136:
                break
            kind = rec[4]
            tid, hid, _plen = struct.unpack("<QII", rec[24:40])
            ret_val = struct.unpack("<Q", rec[64:72])[0]
            args_arr = struct.unpack("<8Q", rec[72:136])
            ring_evs.append((kind, tid, hid, ret_val, args_arr))
            off += tlen
        distinct_tids = {e[1] for e in ring_evs if e[2] == 0}
        assert len(distinct_tids) >= 4, f"Expected >=4 distinct worker tids, got {distinct_tids}"
        objc_enters = [e for e in ring_evs if e[2] == 1 and e[0] == 1]
        objc_leaves = [e for e in ring_evs if e[2] == 1 and e[0] == 2]
        assert any(e[4][2] == 0x42 for e in objc_enters), objc_enters
        assert any(e[3] == (0x42 * 0x1337 + 0xBEEF) for e in objc_leaves), objc_leaves

        print("  [1/4] ObjC+MT stealth probe PASS", flush=True)

        # 2. Full-register live zeus-stub + live HW single-step qZeus.RecordTtd
        spin_c = tmp / "spin.c"
        spin_c.write_text(SPIN_VICTIM_C)
        spin_bin = tmp / "spin_arm64"
        ent_plist = tmp / "get_task_allow.plist"
        ent_plist.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n'
        )
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-O0", str(spin_c), "-o", str(spin_bin)], check=True)
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent_plist), str(spin_bin)], check=True, capture_output=True)
        spin_proc = subprocess.Popen([str(spin_bin)], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
        stub_proc = None
        try:
            ready = spin_proc.stderr.readline()
            assert "SPIN_READY" in ready, ready
            stub_port = find_free_port()
            stub_proc = subprocess.Popen(
                [str(zeus_stub), "--attach", str(spin_proc.pid), "--consent", "--listen", f"127.0.0.1:{stub_port}"],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
            )
            deadline = time.perf_counter() + 4.0
            connected = False
            while time.perf_counter() < deadline:
                if stub_proc.poll() is not None:
                    break
                try:
                    with socket.create_connection(("127.0.0.1", stub_port), timeout=0.2):
                        connected = True
                        break
                except OSError:
                    time.sleep(0.05)
            assert connected, (
                stub_proc.poll(),
                stub_proc.stderr.read() if stub_proc.stderr else "",
            )

            with mcp([str(zeus), "--mcp"]) as (call, _):
                sq = call(
                    "zeus_probe",
                    {"action": "stub_query", "host_port": f"127.0.0.1:{stub_port}",
                     "query_modules": True, "read_registers": True, "record_ttd_steps": 10},
                )
                regs = sq["registers"]["registers"]
                assert len(regs) >= 32 and "x0" in regs and "pc" in regs, regs
                ttd = sq["ttd_trace"]
                assert len(ttd["events"]) >= 8, ttd
                pcs = [ev["pc"] for ev in ttd["events"]]
                assert len(set(pcs)) >= 2, pcs

                loaded = call("zeus_ttd", {"action": "load", "trace": ttd})
                assert loaded["events_count"] == len(ttd["events"]), loaded
                c_res = call("zeus_ttd", {"action": "continue"})
                r_res = call("zeus_ttd", {"action": "reverse_step"})
                assert r_res["seq"] == c_res["seq"] - 1 and r_res["registers"]["pc"] == ttd["events"][-2]["pc"], (c_res, r_res)
        finally:
            if stub_proc:
                stub_proc.terminate()
                stub_proc.wait(timeout=3)
            spin_proc.terminate()
            spin_proc.wait(timeout=3)
        print("  [2/4] live zeus-stub RecordTtd PASS", flush=True)

        # 3. Multi-CPU perf.data (sideband + per-CPU demux) + Intel PT SDM packets
        perf_path = tmp / "multicpu.perf.data"
        aux0 = encode_pt_sdm_stream(0x401000, 0x402100)
        aux1 = encode_pt_sdm_stream(0x401000, 0x402200)
        perf_path.write_bytes(build_multicpu_perf_data("/tmp/multi_app", 0x401000, aux0, aux1))
        with mcp([str(zeus), "--mcp"]) as (call, _):
            d0 = call("zeus_ttd", {"action": "decode_perf_data", "path": str(perf_path), "aux_format": "pt", "cpu": 0})
            d1 = call("zeus_ttd", {"action": "decode_perf_data", "path": str(perf_path), "aux_format": "pt", "cpu": 1})
            assert d0["aux_cpus"] == [0, 1], d0
            assert len(d0["sideband_events"]) == 3, d0["sideband_events"]
            assert any(t[1] == "0x402100" for t in d0["indirect_targets"]), d0
            assert any(t[1] == "0x402200" for t in d1["indirect_targets"]), d1
            assert not any(t[1] == "0x402200" for t in d0["indirect_targets"]), d0
        print("  [3/4] multi-CPU perf.data + PT SDM PASS", flush=True)

        # 4. OpenSSL KDNet ms_cbc (control resync + CBC + HMAC-SHA256) + Kernel Object Walkers & CR3 Read
        kd_key_str = "1a2b.3c4d.5e6f.7g8h"
        kd_port, kd_stop, kd_thr, saw = start_kdnet_ms_cbc_server(ms_kdnet_key_from_base36(kd_key_str))
        user_va = 0x0000020000401000
        user_secret = b"CROSS_CR3_VAULT_SECRET_M159"
        kdump_bytes, user_cr3 = build_kernel_objects_dump(1337, "vault.exe", user_va, user_secret)
        kdump_path = tmp / "kernel_objs.dmp"
        kdump_path.write_bytes(kdump_bytes)
        try:
            with mcp([str(zeus), "--mcp"]) as (call, _):
                ver = call(
                    "zeus_ttd",
                    {"action": "kdnet_probe", "host_port": f"127.0.0.1:{kd_port}", "kdnet_key": kd_key_str,
                     "kdnet_op": "get_version", "protocol": "ms_cbc"},
                )
                assert ver["result"] == {"major": 10, "minor": 26100}, ver
                rmem = call(
                    "zeus_ttd",
                    {"action": "kdnet_probe", "host_port": f"127.0.0.1:{kd_port}", "kdnet_key": kd_key_str,
                     "kdnet_op": "read_virtual", "address": "0xFFFFF80000100000", "length": 14, "protocol": "ms_cbc"},
                )
                assert bytes.fromhex(rmem["result"]["hex"]) == b"M159_MS_CBC_OK", rmem
                assert saw["control_resync"] >= 2 and saw["data"] >= 2, saw

                objs = call("zeus_debug_dump", {"action": "kernel_objects", "path": str(kdump_path)})
                assert [m["base_name"] for m in objs["modules"]] == ["ntoskrnl.exe", "ci.dll"], objs
                assert [(p["pid"], p["image_file_name"]) for p in objs["processes"]] == [
                    (4, "System"), (1337, "vault.exe")
                ], objs
                vault_cr3 = objs["processes"][1]["directory_table_base"]
                assert vault_cr3 == user_cr3, objs

                # Reading user VA under kernel CR3 must fail; reading under vault.exe CR3 must succeed.
                failed = False
                try:
                    call("zeus_debug_dump", {"action": "read_memory", "address": f"0x{user_va:X}", "length": len(user_secret)})
                except Exception:
                    failed = True
                assert failed, "Expected user VA read under kernel CR3 to fail"

                ok_mem = call(
                    "zeus_debug_dump",
                    {"action": "read_memory", "address": f"0x{user_va:X}",
                     "cr3": f"0x{vault_cr3:X}", "length": len(user_secret)},
                )
                assert ok_mem["ascii"] == user_secret.decode(), ok_mem
        finally:
            kd_stop.set()
            kd_thr.join(timeout=2)

    dt = time.perf_counter() - t0
    print(f"verify_m15_9_sota: ALL 4 M15.9 SOTA CHECKS PASS in {dt:.2f}s")


if __name__ == "__main__":
    main()
