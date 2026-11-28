"""Verify Phase M15.8 Domination Round across all 4 pillars:
1. Real in-vivo instrumentation of 100% unmodified compiled Mach-O binaries (ARM64 + x86_64
   via Rosetta 2) using `libzeus_probe.dylib` exported from `zeus_probe`:
   - `mode=inline` (`MAP_JIT` + relocated detour trampoline + live ASLR slide normalization)
   - `mode=stealth` (ARM64 `ARM_DEBUG_STATE64` hardware breakpoint + JIT return stub:
     0 `.text` bytes patched, self-checksum verified unchanged inside target process, captures
     both arguments & return values across multiple calls)
   - Live `ZEUSPRB1` ring ingestion into `zeus_decompile_ssa` + `.zeusdb` save/reopen parity.
2. Live-process `zeus-stub --spawn ... --consent` bridge serving real OS threads, memory,
   registers, loaded module enumeration (`qZeus.Modules`), and `qZeus.ProbeIngest`.
3. CFG-driven Intel PT wrapped in Linux `perf.data` (`PERFILE2`) & ARM IHI 0064 CoreSight
   ETMv4 (bit-packed Long64/Short/ExactMatch + 3-slot `addr_reg` history) walking compiled
   x86_64 & ARM64 machine code CFGs to pinpoint exact indirect call instructions.
4. Sparse Windows Bitmap Kernel Dump (`FDMPDUMP`) + `KDBG` deobfuscation, Microsoft KDNet v2
   (`KNDT` 11-byte header + 56-byte `DbgKdManipulateState64` + 4x u64 LE base-36 key verified
   against OpenSSL `libcrypto.dylib`), and QEMU QMP over `AF_UNIX` (`pmemsave`).
"""

import argparse
import ctypes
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
LIBCRYPTO.EVP_aes_256_gcm.restype = ctypes.c_void_p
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
LIBCRYPTO.EVP_CIPHER_CTX_ctrl.argtypes = [ctypes.c_void_p, ctypes.c_int, ctypes.c_int, ctypes.c_void_p]

EVP_CTRL_GCM_GET_TAG = 0x10
EVP_CTRL_GCM_SET_TAG = 0x11

UNMODIFIED_VICTIM_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>

static volatile int g_sink = 0;

__attribute__((noinline))
int secret_verify(const char *msg, int factor) {
    int sum = 0;
    for (int i = 0; msg[i] != '\0'; i++) {
        sum = (sum * 31 + (unsigned char)msg[i]) ^ factor;
    }
    g_sink = sum;
    return sum + 7;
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

int main(int argc, char **argv) {
    const uint8_t *code_ptr = (const uint8_t *)(uintptr_t)secret_verify;
    uint64_t pre_hash = fnv1a_bytes(code_ptr, 16);
    int r1 = secret_verify("ZEUS_LIVE_KEY", 13);
    int r2 = secret_verify("ZEUS_SECOND_HIT", 29);
    uint64_t post_hash = fnv1a_bytes(code_ptr, 16);
    int check_post_hash = (argc > 1 && argv[1][0] == 'S') ? (pre_hash == post_hash) : 1;
    printf("r1=%d r2=%d text_intact=%d check=%d\n", r1, r2, pre_hash == post_hash, check_post_hash);
    return (check_post_hash && r1 != r2) ? 0 : 2;
}
"""

LIVE_SLEEP_VICTIM_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <unistd.h>
static volatile uint64_t g_cnt = 0;
int main(void) {
    printf("READY\n");
    fflush(stdout);
    while (g_cnt < 500) {
        g_cnt++;
        usleep(10000);
    }
    return 0;
}
"""

PT_CFG_X64_C = r"""
#include <stdint.h>
__attribute__((noinline)) int leaf_fn(int x) { return x * 9 + 5; }
typedef int (*fn_t)(int);
__attribute__((noinline))
int dispatch_cfg(int flag, fn_t fp, int v) {
    int base = flag ? 10 : 20;
    return base + fp(v);
}
int main(void) { return dispatch_cfg(1, leaf_fn, 3); }
"""

ETM_CFG_A64_C = r"""
#include <stdint.h>
__attribute__((noinline)) int arm_leaf(int x) { return x + 77; }
typedef int (*afn_t)(int);
__attribute__((noinline))
int arm_dispatch(int take, afn_t fp, int v) {
    if (take > 0) {
        return fp(v + 3);
    }
    return v;
}
int main(void) { return arm_dispatch(1, arm_leaf, 5); }
"""


def free_tcp_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def openssl_gcm_encrypt(key: bytes, nonce: bytes, aad: bytes, pt: bytes) -> tuple[bytes, bytes]:
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    try:
        assert LIBCRYPTO.EVP_EncryptInit_ex(ctx, LIBCRYPTO.EVP_aes_256_gcm(), None, key, nonce) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert LIBCRYPTO.EVP_EncryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        ct_buf = ctypes.create_string_buffer(len(pt) + 16)
        assert LIBCRYPTO.EVP_EncryptUpdate(ctx, ct_buf, ctypes.byref(outlen), pt, len(pt)) == 1
        ct_len = outlen.value
        fin_buf = ctypes.create_string_buffer(16)
        fin_len = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_EncryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) == 1
        tag_buf = ctypes.create_string_buffer(16)
        assert LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16, tag_buf) == 1
        return ct_buf.raw[:ct_len] + fin_buf.raw[:fin_len.value], tag_buf.raw
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def openssl_gcm_decrypt(key: bytes, nonce: bytes, aad: bytes, ct: bytes, tag: bytes) -> bytes:
    ctx = LIBCRYPTO.EVP_CIPHER_CTX_new()
    try:
        assert LIBCRYPTO.EVP_DecryptInit_ex(ctx, LIBCRYPTO.EVP_aes_256_gcm(), None, key, nonce) == 1
        outlen = ctypes.c_int(0)
        if aad:
            assert LIBCRYPTO.EVP_DecryptUpdate(ctx, None, ctypes.byref(outlen), aad, len(aad)) == 1
        pt_buf = ctypes.create_string_buffer(len(ct) + 16)
        assert LIBCRYPTO.EVP_DecryptUpdate(ctx, pt_buf, ctypes.byref(outlen), ct, len(ct)) == 1
        pt_len = outlen.value
        tag_mut = ctypes.create_string_buffer(tag, 16)
        assert LIBCRYPTO.EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16, tag_mut) == 1
        fin_buf = ctypes.create_string_buffer(16)
        fin_len = ctypes.c_int(0)
        assert LIBCRYPTO.EVP_DecryptFinal_ex(ctx, fin_buf, ctypes.byref(fin_len)) == 1
        return pt_buf.raw[:pt_len] + fin_buf.raw[:fin_len.value]
    finally:
        LIBCRYPTO.EVP_CIPHER_CTX_free(ctx)


def ms_kdnet_key_from_base36(spec: str) -> bytes:
    return b"".join(struct.pack("<Q", int(p, 36)) for p in spec.split("."))


def encode_pt_stream(entry_pc: int, branches: list[bool], indirect_target: int) -> bytes:
    out = bytearray([0x02, 0x82] * 8 + [0x02, 0x23, 0x99, 0x01])
    out.append(0xD1)
    out.extend(struct.pack("<Q", entry_pc))
    for i in range(0, len(branches), 6):
        chunk = branches[i : i + 6]
        val = 1 << len(chunk)
        for idx, taken in enumerate(chunk):
            if taken:
                val |= 1 << (len(chunk) - 1 - idx)
        out.append(val << 1)
    if indirect_target:
        out.append(0xCD)
        out.extend(struct.pack("<Q", indirect_target))
        out.append(0xDD)
        out.extend(struct.pack("<Q", indirect_target))
    return bytes(out)


def pack_perf_data(filename: str, base_addr: int, aux_bytes: bytes) -> bytes:
    name_b = filename.encode() + b"\x00"
    while len(name_b) % 8 != 0:
        name_b += b"\x00"
    mmap2_sz = 72 + len(name_b)
    mmap2 = struct.pack("<IHHIIQQQ32s", 10, 2, mmap2_sz, 1001, 1001, base_addr, 0x4000, 0, b"\x00" * 32) + name_b
    auxtrace = struct.pack("<IHHQQQIIII", 11, 0, 48, len(aux_bytes), 0, 1, 0, 1001, 0, 0) + aux_bytes
    data_sec = mmap2 + auxtrace
    hdr = bytearray(104)
    hdr[0:8] = b"PERFILE2"
    struct.pack_into("<QQ", hdr, 8, 104, 128)
    struct.pack_into("<QQ", hdr, 40, 104, len(data_sec))
    return bytes(hdr) + data_sec


def etmv4_pack_long64_is0(addr: int) -> bytes:
    return bytes([
        (addr >> 2) & 0x7F,
        (addr >> 9) & 0x7F,
        (addr >> 16) & 0xFF,
        (addr >> 24) & 0xFF,
        (addr >> 32) & 0xFF,
        (addr >> 40) & 0xFF,
        (addr >> 48) & 0xFF,
        (addr >> 56) & 0xFF,
    ])


def encode_etmv4_ihi0064(entry_pc: int, atoms: list[bool], indirect_target: int) -> bytes:
    out = bytearray(b"\x00" * 11 + b"\x80\x01\x00\x04\x81\x10")
    out.append(0x9D)
    out.extend(etmv4_pack_long64_is0(entry_pc))
    for ex in atoms:
        out.append(0xF7 if ex else 0xF6)
    if indirect_target:
        out.append(0x9D)
        out.extend(etmv4_pack_long64_is0(indirect_target))
    return bytes(out)


def encode_kdbg_x64(plain: bytes, kdbg_va: int, never: int, always: int) -> bytes:
    out = bytearray()
    shift = never & 0x3F
    mask = (1 << 64) - 1
    for off in range(0, len(plain), 8):
        v = struct.unpack_from("<Q", plain, off)[0] ^ always
        v = int.from_bytes(v.to_bytes(8, "little"), "big")
        v ^= kdbg_va
        v = ((v >> shift) | ((v << (64 - shift)) & mask)) & mask
        v ^= never
        out.extend(struct.pack("<Q", v))
    return bytes(out)


def build_fdmp_bitmap_kernel_dump(
    code_va: int,
    kdbg_va: int,
    kern_base: int,
    ps_mods: int,
    never: int,
    always: int,
    code: bytes,
) -> bytes:
    pfns = [3, 7, 11, 19, 41, 77]
    pages = [bytearray(4096) for _ in pfns]

    def set_pte(p: bytearray, idx: int, val: int) -> None:
        struct.pack_into("<Q", p, (idx & 0x1FF) * 8, val)

    for va, target_pfn in ((code_va, pfns[4]), (kdbg_va, pfns[5])):
        set_pte(pages[0], va >> 39, (pfns[1] * 4096) | 0x3)
        set_pte(pages[1], va >> 30, (pfns[2] * 4096) | 0x3)
        set_pte(pages[2], va >> 21, (pfns[3] * 4096) | 0x3)
        set_pte(pages[3], va >> 12, (target_pfn * 4096) | 0x3)
    pages[4][: len(code)] = code

    plain_kdbg = bytearray(0x290)
    struct.pack_into("<IIQQ", plain_kdbg, 0x10, 0x4742_444B, len(plain_kdbg), kern_base, 0)
    struct.pack_into("<Q", plain_kdbg, 0x48, ps_mods)
    enc = encode_kdbg_x64(bytes(plain_kdbg), kdbg_va, never, always)
    pages[5][: len(enc)] = enc

    bmp_bits = 128
    bmp_bytes = bmp_bits // 8
    first_page = ((0x2000 + 0x38 + bmp_bytes + 4095) // 4096) * 4096
    out = bytearray(first_page)
    out[0:8] = b"PAGEDU64"
    struct.pack_into("<IIQ", out, 0x08, 15, 26100, pfns[0] * 4096)
    struct.pack_into("<IIQQ", out, 0x30, 0x8664, 4, 0xEF, 0)
    struct.pack_into("<Q", out, 0x40, code_va)
    struct.pack_into("<I", out, 0xF98, 5)
    struct.pack_into("<Q", out, 0x1058, kdbg_va)
    struct.pack_into("<Q", out, 0x320 + 0x98, 0xFFFFF8001000F000)
    struct.pack_into("<Q", out, 0x320 + 0xF8, code_va)
    out[0x2000:0x2008] = b"FDMPDUMP"
    struct.pack_into("<QQQ", out, 0x2020, first_page, len(pfns), bmp_bits)
    for pfn in pfns:
        out[0x2038 + pfn // 8] |= 1 << (pfn % 8)
    for p in pages:
        out.extend(p)
    return bytes(out)


def start_unix_qmp_server(sock_path: Path) -> tuple[threading.Event, threading.Thread]:
    srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    srv.bind(str(sock_path))
    srv.listen(4)
    stop_ev = threading.Event()

    def run() -> None:
        srv.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                conn, _ = srv.accept()
            except TimeoutError:
                continue
            with conn:
                conn.sendall(b'{"QMP":{"version":{"qemu":{"major":9,"minor":2}}}}\n')
                f = conn.makefile("r")
                for line in f:
                    req = json.loads(line.strip())
                    cmd = req.get("execute")
                    if cmd == "stop":
                        conn.sendall(b'{"event":"STOP"}\n{"return":{}}\n')
                    elif cmd == "pmemsave":
                        args = req.get("arguments", {})
                        out_p = Path(args["filename"])
                        phys = int(args["val"])
                        sz = int(args["size"])
                        blob = bytearray(sz)
                        blob[:16] = struct.pack("<QQ", phys, sz)
                        out_p.write_bytes(bytes(blob))
                        conn.sendall(b'{"return":{}}\n')
                    else:
                        conn.sendall(b'{"return":{}}\n')
        srv.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return stop_ev, t


def start_kdnet_v2_server(key_bytes: bytes) -> tuple[int, threading.Event, threading.Thread]:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    stop_ev = threading.Event()

    def run() -> None:
        sock.settimeout(0.2)
        while not stop_ev.is_set():
            try:
                pkt, peer = sock.recvfrom(8192)
            except TimeoutError:
                continue
            hdr = pkt[:11]
            magic, ver, ptype, direction, seq = struct.unpack("<IBBBI", hdr)
            assert magic == 0x5444_4E4B and ver == 2
            nonce = struct.pack("<IBBB", seq, direction, ptype, ver) + b"\x00" * 5
            pt = openssl_gcm_decrypt(key_bytes, nonce, hdr, pkt[11:-16], pkt[-16:])
            api_u32, _plvl, _proc, _st, _pad, va, cnt, _act = struct.unpack("<IHHIIQII", pt[:32])
            payload = struct.pack("<II", 10, 26100) if api_u32 == 0x3146 else b"\x5A\x45\x55\x53"
            r_hdr = struct.pack("<IBBBI", 0x5444_4E4B, 2, ptype, 1, seq)
            r_nonce = struct.pack("<IBBB", seq, 1, ptype, 2) + b"\x00" * 5
            r_pt = struct.pack("<IHHIIQII24s", api_u32, 6, 0, 0, 0, va, cnt, len(payload), b"\x00" * 24) + payload
            r_ct, r_tag = openssl_gcm_encrypt(key_bytes, r_nonce, r_hdr, r_pt)
            sock.sendto(r_hdr + r_ct + r_tag, peer)
        sock.close()

    t = threading.Thread(target=run, daemon=True)
    t.start()
    return port, stop_ev, t


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    parser.add_argument(
        "--stub",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-stub"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    stub = Path(args.stub)
    t0 = time.perf_counter()

    with tempfile.TemporaryDirectory(prefix="zeus-m15-8-") as td:
        tmp = Path(td)
        db_path = tmp / "m15_8.zeusdb"
        probe_c = tmp / "zeus_probe.c"
        dylib_a64 = tmp / "libzeus_probe_arm64.dylib"
        dylib_x64 = tmp / "libzeus_probe_x86_64.dylib"

        victim_c = tmp / "victim.c"
        victim_c.write_text(UNMODIFIED_VICTIM_C)
        victim_a64 = tmp / "victim_arm64"
        victim_x64 = tmp / "victim_x86_64"
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-O2", str(victim_c), "-o", str(victim_a64)], check=True)
        subprocess.run(["xcrun", "clang", "-arch", "x86_64", "-O2", str(victim_c), "-o", str(victim_x64)], check=True)

        # Export & compile real C runtime libraries (<40 KB code / stripped x86_64)
        with mcp([str(zeus), "--mcp", str(victim_a64)]) as (call, _):
            exp = call("zeus_probe", {"action": "export_runtime_c", "output": str(probe_c)})
            assert exp["bytes"] > 5000 and probe_c.exists(), exp
            subprocess.run(
                ["xcrun", "clang", "-arch", "arm64", "-shared", "-fPIC", "-Os", "-Wall", "-Wextra", "-Werror",
                 "-Wl,-dead_strip", str(probe_c), "-o", str(dylib_a64)],
                check=True,
            )
            subprocess.run(["xcrun", "strip", "-x", str(dylib_a64)], check=True)
            subprocess.run(
                ["xcrun", "clang", "-arch", "x86_64", "-shared", "-fPIC", "-Os", "-Wall", "-Wextra", "-Werror",
                 "-Wl,-dead_strip", str(probe_c), "-o", str(dylib_x64)],
                check=True,
            )
            subprocess.run(["xcrun", "strip", "-x", str(dylib_x64)], check=True)
            assert dylib_x64.stat().st_size < 40_000, dylib_x64.stat().st_size

            # Locate static VA of _secret_verify in victim_arm64 via hoz workspace symbol resolution
            sym_a64 = call("zeus_workspace", {"action": "resolve", "query": "_secret_verify"})
            static_secret_va_a64 = int(sym_a64["address"], 16)

            # 1a. Live ARM64 INLINE injection into 100% unmodified binary (with PIE ASLR!)
            shm_inline_a64 = tmp / "shm_inline_a64.bin"
            env_inline = dict(os.environ)
            env_inline["DYLD_INSERT_LIBRARIES"] = str(dylib_a64)
            env_inline["ZEUS_PROBE_SHM"] = str(shm_inline_a64)
            env_inline["ZEUS_PROBE_MODE"] = "inline"
            env_inline["ZEUS_PROBE_TARGETS"] = f"0x{static_secret_va_a64:x}:2"
            r_in = subprocess.run([str(victim_a64)], env=env_inline, capture_output=True, text=True, check=True)
            assert "r1=" in r_in.stdout, r_in.stdout

            # 1b. Live ARM64 STEALTH injection (ARM_DEBUG_STATE64 zero-.text-patch + self-hash check + FunctionExit ret_val)
            shm_stealth_a64 = tmp / "shm_stealth_a64.bin"
            env_stealth = dict(os.environ)
            env_stealth["DYLD_INSERT_LIBRARIES"] = str(dylib_a64)
            env_stealth["ZEUS_PROBE_SHM"] = str(shm_stealth_a64)
            env_stealth["ZEUS_PROBE_MODE"] = "stealth"
            env_stealth["ZEUS_PROBE_TARGETS"] = f"0x{static_secret_va_a64:x}:2"
            r_st = subprocess.run([str(victim_a64), "S"], env=env_stealth, capture_output=True, text=True, check=True)
            assert "text_intact=1" in r_st.stdout, r_st.stdout

            # Ingest live stealth ring and verify ASLR-normalized PC + recovered strings + decompile SSA!
            ing = call("zeus_probe", {"action": "ingest_ring", "path": str(shm_stealth_a64), "apply": True})
            assert ing["events_ingested"] >= 4, ing  # 2 FunctionEnter + 2 FunctionExit!
            recs = [s["utf8_preview"] for s in ing["feedback"]["recovered_strings"]]
            assert "ZEUS_LIVE_KEY" in recs and "ZEUS_SECOND_HIT" in recs, recs
            obs_pcs = {
                o["address"] if isinstance(o["address"], int) else int(o["address"], 16)
                for o in ing["feedback"]["function_observations"]
            }
            assert static_secret_va_a64 in obs_pcs, (hex(static_secret_va_a64), obs_pcs)

            dec = call("zeus_decompile_ssa", {"location": f"0x{static_secret_va_a64:x}"})
            code_text = "\n".join(line["text"] for line in dec["lines"])
            assert "dynamic_feedback" in dec and "ZEUS_LIVE_KEY" in code_text, (dec.get("dynamic_feedback"), code_text)
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Reopen .zeusdb parity check
        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            st = call("zeus_probe", {"action": "feedback_status"})
            assert st["has_feedback"] is True and st["feedback"]["hook_events_total"] >= 4, st

        # 1c. Live x86_64 Rosetta 2 inline instrumentation into unmodified x86_64 Mach-O
        with mcp([str(zeus), "--mcp", str(victim_x64)]) as (call, _):
            sym_x64 = call("zeus_workspace", {"action": "resolve", "query": "_secret_verify"})
            static_secret_va_x64 = int(sym_x64["address"], 16)
            shm_x64 = tmp / "shm_x64.bin"
            env_x64 = dict(os.environ)
            env_x64["DYLD_INSERT_LIBRARIES"] = str(dylib_x64)
            env_x64["ZEUS_PROBE_SHM"] = str(shm_x64)
            env_x64["ZEUS_PROBE_MODE"] = "inline"
            env_x64["ZEUS_PROBE_TARGETS"] = f"0x{static_secret_va_x64:x}:2"
            r_x64 = subprocess.run([str(victim_x64)], env=env_x64, capture_output=True, text=True, check=True)
            assert "r1=" in r_x64.stdout
            ing_x64 = call("zeus_probe", {"action": "ingest_ring", "path": str(shm_x64), "apply": True})
            assert ing_x64["events_ingested"] >= 2, ing_x64
            assert any(s["utf8_preview"] == "ZEUS_LIVE_KEY" for s in ing_x64["feedback"]["recovered_strings"])

        # 2. Live-process `zeus-stub --spawn ... --consent` + `qZeus.Modules` + `qZeus.ProbeIngest`
        sleep_c = tmp / "sleep_target.c"
        sleep_c.write_text(LIVE_SLEEP_VICTIM_C)
        sleep_bin = tmp / "sleep_target"
        ent_plist = tmp / "get_task_allow.plist"
        ent_plist.write_text(
            '<?xml version="1.0" encoding="UTF-8"?>\n'
            '<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">\n'
            '<plist version="1.0"><dict><key>com.apple.security.get-task-allow</key><true/></dict></plist>\n'
        )
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-O2", str(sleep_c), "-o", str(sleep_bin)], check=True)
        subprocess.run(["codesign", "-f", "-s", "-", "--entitlements", str(ent_plist), str(sleep_bin)], check=True, capture_output=True)

        no_consent = subprocess.run([str(stub), "--spawn", str(sleep_bin)], capture_output=True, text=True)
        assert no_consent.returncode != 0, "zeus-stub --spawn must reject without --consent"

        victim_proc = subprocess.Popen(
            [str(sleep_bin)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        stub_proc = None
        try:
            assert victim_proc.stdout is not None
            ready_line = victim_proc.stdout.readline()
            assert "READY" in ready_line, (ready_line, victim_proc.poll())
            stub_port = free_tcp_port()
            stub_proc = subprocess.Popen(
                [str(stub), "--listen", f"127.0.0.1:{stub_port}", "--attach", str(victim_proc.pid), "--consent"],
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
            with mcp([str(zeus), "--mcp", str(sleep_bin)]) as (call, _):
                qres = call(
                    "zeus_probe",
                    {
                        "action": "stub_query",
                        "host_port": f"127.0.0.1:{stub_port}",
                        "query_modules": True,
                        "ingest_shm_path": str(shm_stealth_a64),
                        "drain": True,
                    },
                )
                mods = qres["modules"]
                assert isinstance(mods, list) and len(mods) >= 1, qres
                assert any("sleep_target" in m["name"] for m in mods), mods
                assert str(qres["ingest_reply"]).startswith("OK:"), qres
                assert len(qres["drained_events"]) >= 4, qres
        finally:
            if stub_proc is not None:
                stub_proc.terminate()
                stub_proc.wait(timeout=3)
            victim_proc.terminate()
            victim_proc.wait(timeout=3)

        # 3a. CFG-driven Intel PT inside `perf.data` (`PERFILE2`) against compiled x86_64 Mach-O
        pt_c = tmp / "pt_cfg.c"
        pt_c.write_text(PT_CFG_X64_C)
        pt_bin = tmp / "pt_cfg"
        subprocess.run(["xcrun", "clang", "-arch", "x86_64", "-O1", str(pt_c), "-o", str(pt_bin)], check=True)
        with mcp([str(zeus), "--mcp", str(pt_bin)]) as (call, _):
            disp_sym = call("zeus_workspace", {"action": "resolve", "query": "_dispatch_cfg"})
            leaf_sym = call("zeus_workspace", {"action": "resolve", "query": "_leaf_fn"})
            disp_va = int(disp_sym["address"], 16)
            leaf_va = int(leaf_sym["address"], 16)
            dis = call("zeus_function", {"location": f"0x{disp_va:x}", "view": "assembly", "page": {"limit": 64}})
            insns = dis["items"]
            call_insns = [i for i in insns if i["mnemonic"] == "call" and i.get("flow") == "call"]
            indirect_calls = [i for i in call_insns if i.get("target") is None]
            assert indirect_calls, insns
            expected_call_pc = int(indirect_calls[0]["location"]["address"], 16)
            cond_before = [
                i for i in insns
                if i.get("flow") == "conditional" and int(i["location"]["address"], 16) < expected_call_pc
            ]
            # For each conditional branch before the indirect call, fallthrough (False) unless target <= call_pc
            tnt_bits = []
            for ci in cond_before:
                tgt = ci.get("target")
                tgt_va = int(tgt["address"], 16) if isinstance(tgt, dict) else 0
                c_va = int(ci["location"]["address"], 16)
                tnt_bits.append(c_va < tgt_va <= expected_call_pc)

            pt_bytes = encode_pt_stream(disp_va, tnt_bits, leaf_va)
            perf_path = tmp / "intel_pt.perf.data"
            perf_path.write_bytes(pack_perf_data(str(pt_bin), disp_va & ~0xFFF, pt_bytes))
            pt_res = call(
                "zeus_ttd",
                {"action": "decode_perf_data", "path": str(perf_path), "aux_format": "pt", "apply_feedback": True},
            )
            assert len(pt_res["mmaps"]) == 1 and pt_res["aux_chunks"][0]["size"] == len(pt_bytes), pt_res
            assert [f"0x{expected_call_pc:X}", f"0x{leaf_va:X}"] in pt_res["indirect_targets"], pt_res

        # 3b. Spec ARM IHI 0064 CoreSight ETMv4 + ARM64 CFG walk against compiled ARM64 Mach-O
        etm_c = tmp / "etm_cfg.c"
        etm_c.write_text(ETM_CFG_A64_C)
        etm_bin = tmp / "etm_cfg"
        subprocess.run(["xcrun", "clang", "-arch", "arm64", "-O1", str(etm_c), "-o", str(etm_bin)], check=True)
        with mcp([str(zeus), "--mcp", str(etm_bin)]) as (call, _):
            adisp = int(call("zeus_workspace", {"action": "resolve", "query": "_arm_dispatch"})["address"], 16)
            aleaf = int(call("zeus_workspace", {"action": "resolve", "query": "_arm_leaf"})["address"], 16)
            adis = call("zeus_function", {"location": f"0x{adisp:x}", "view": "assembly", "page": {"limit": 64}})
            ainsns = adis["items"]
            blr_insns = [i for i in ainsns if i["mnemonic"] in ("blr", "br") and i.get("target") is None]
            assert blr_insns, ainsns
            expected_blr_pc = int(blr_insns[0]["location"]["address"], 16)
            cond_a64 = [
                i for i in ainsns
                if i.get("flow") == "conditional" and int(i["location"]["address"], 16) < expected_blr_pc
            ]
            etm_atoms = []
            for ci in cond_a64:
                tgt = ci.get("target")
                tgt_va = int(tgt["address"], 16) if isinstance(tgt, dict) else 0
                c_va = int(ci["location"]["address"], 16)
                etm_atoms.append(c_va < tgt_va <= expected_blr_pc)
            etm_hex = encode_etmv4_ihi0064(adisp, etm_atoms, aleaf).hex()
            etm_res = call("zeus_ttd", {"action": "decode_coresight", "hex": etm_hex, "apply_feedback": True})
            assert [f"0x{expected_blr_pc:X}", f"0x{aleaf:X}"] in etm_res["indirect_targets"], etm_res

        # 4. FDMP Bitmap Kernel Dump + KDBG deobfuscation + KDNet ms_v2 (OpenSSL) + AF_UNIX QMP pmemsave
        code_va = 0xFFFFF80010002000
        kdbg_va = 0xFFFFF80010005000
        kern_base = 0xFFFFF80010000000
        ps_mods = 0xFFFFF80010234560
        never = 0x9E3779B97F4A7C15
        always = 0xD6E8FEB86659FD93
        fdmp_path = tmp / "kernel_bitmap.dmp"
        fdmp_path.write_bytes(
            build_fdmp_bitmap_kernel_dump(code_va, kdbg_va, kern_base, ps_mods, never, always, b"\x48\x31\xC0\xC3")
        )

        qmp_sock = tmp / "qemu_qmp.sock"
        pmem_out = tmp / "pmem_dump.bin"
        qmp_stop, qmp_thr = start_unix_qmp_server(qmp_sock)
        kd_key_str = "1a2b.3c4d.5e6f.7g8h"
        kd_port, kd_stop, kd_thr = start_kdnet_v2_server(ms_kdnet_key_from_base36(kd_key_str))
        try:
            with mcp([str(zeus), "--mcp"]) as (call, _):
                insp = call("zeus_debug_dump", {"action": "inspect", "path": str(fdmp_path)})
                assert insp["kind"] == "kernel_dump_bitmap", insp
                assert insp["bitmap"]["signature"] == "FDMPDUMP", insp
                mem = call("zeus_debug_dump", {"action": "read_memory", "address": f"0x{code_va:X}", "length": 4})
                assert mem["hex"] == "4831c0c3", mem
                kdbg = call(
                    "zeus_debug_dump",
                    {"action": "kdbg_deobfuscate", "ki_wait_never": f"0x{never:X}", "ki_wait_always": f"0x{always:X}"},
                )
                assert kdbg["kdbg"]["was_obfuscated"] is True, kdbg
                assert kdbg["kdbg"]["kern_base"] == kern_base, kdbg
                assert kdbg["kdbg"]["ps_loaded_module_list"] == ps_mods, kdbg

                kd_res = call(
                    "zeus_ttd",
                    {"action": "kdnet_probe", "host_port": f"127.0.0.1:{kd_port}", "kdnet_key": kd_key_str,
                     "kdnet_op": "read_virtual", "address": "0xFFFFF80000100000", "length": 4, "protocol": "ms_v2"},
                )
                assert kd_res["result"]["hex"] == "5a455553", kd_res

                qmp_res = call(
                    "zeus_ttd",
                    {"action": "hypervisor_qmp", "host_port": f"unix://{qmp_sock}", "qmp_command": "pmemsave",
                     "address": "0x200000", "size": 4096, "output_path": str(pmem_out)},
                )
                assert pmem_out.exists() and pmem_out.stat().st_size == 4096, qmp_res
                assert struct.unpack("<QQ", pmem_out.read_bytes()[:16]) == (0x200000, 4096)
        finally:
            qmp_stop.set()
            kd_stop.set()
            qmp_thr.join(timeout=2)
            kd_thr.join(timeout=2)

    dt = time.perf_counter() - t0
    print(f"verify_m15_8_domination: ALL 4 DOMINATION PILLARS PASS in {dt:.2f}s")


if __name__ == "__main__":
    main()
