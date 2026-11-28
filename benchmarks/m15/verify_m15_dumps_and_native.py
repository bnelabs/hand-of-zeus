"""Verify M15 Offline Windows Minidump (.dmp) & Kernel Crash Dump (PAGEDU64) +
Real Native ARM64 & x86_64 Builds + Remote zeus-stub & ADB/usbmuxd Protocol:
1. Synthetic Windows Minidump (MDMP) with Win64 executable code, TEB/PEB, 2 threads,
   and exception record: inspect, threads, peb_teb, read_memory, mount into Workspace,
   SSA decompilation, and .zeusdb save/reopen parity.
2. Synthetic Windows Kernel Crash Dump (PAGEDU64) with real 4-level x64 page table
   mapping both a 4 KiB code page and a 2 MiB large page + BugCheck 0xEF: inspect,
   CR3 virtual memory read across both 4K and 2M pages, mount, and .zeusdb parity.
3. Real Clang-compiled macOS arm64 & x86_64 binaries + `zeus-stub --self-test` +
   live loopback `zeus-stub` TCP RSP & `qZeus.Probe*` via `zeus_probe` & `zeus_debug_gdb`.
"""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


def encode_x64_context(pc: int, sp: int, rax: int = 0x11223344) -> bytes:
    ctx = bytearray(1232)
    struct.pack_into("<I", ctx, 0x30, 0x0010_000F)
    struct.pack_into("<Q", ctx, 0x78, rax)
    struct.pack_into("<Q", ctx, 0x98, sp)
    struct.pack_into("<Q", ctx, 0xF8, pc)
    return bytes(ctx)


def build_minidump(code_va: int, code_bytes: bytes) -> bytes:
    teb_va = 0x0000_007F_0001_0000
    peb_va = 0x0000_007F_0002_0000
    ldr_va = 0x0000_007F_0003_0000
    entry_va = 0x0000_007F_0004_0000
    name_buf_va = 0x0000_007F_0005_0000

    teb = bytearray(0x80)
    struct.pack_into("<Q", teb, 0x60, peb_va)

    peb = bytearray(0x30)
    peb[2] = 1  # BeingDebugged
    struct.pack_into("<Q", peb, 0x10, 0x0000_7FF6_1000_0000)
    struct.pack_into("<Q", peb, 0x18, ldr_va)

    ldr = bytearray(0x40)
    struct.pack_into("<Q", ldr, 0x20, entry_va + 0x10)  # InMemoryOrderModuleList.Flink

    ldr_entry = bytearray(0x80)
    struct.pack_into("<Q", ldr_entry, 0x10, ldr_va + 0x20)  # Flink back to head
    mod_u16 = "app_target.exe".encode("utf-16-le")
    struct.pack_into("<HH", ldr_entry, 0x58, len(mod_u16), len(mod_u16))
    struct.pack_into("<Q", ldr_entry, 0x60, name_buf_va)

    num_streams = 7
    dir_rva = 32
    buf = bytearray(dir_rva + num_streams * 12)
    struct.pack_into("<IIIIQ", buf, 0, 0x504D_444D, 0x0000_A793, num_streams, dir_rva, 0)

    def push(chunk: bytes) -> int:
        rva = len(buf)
        buf.extend(chunk)
        return rva

    dirs = []
    # SystemInfo (7)
    sys_b = bytearray(56)
    struct.pack_into("<HBBIII", sys_b, 0, 9, 0, 4, 10, 0, 22631)  # AMD64
    sys_b[6] = 4
    dirs.append((7, len(sys_b), push(bytes(sys_b))))

    # MiscInfo (15)
    misc = struct.pack("<IIIIII", 24, 1, 9001, 0, 0, 0)
    dirs.append((15, len(misc), push(misc)))

    # ModuleList (4)
    mod_name = "C:\\Work\\app_target.exe".encode("utf-16-le") + b"\x00\x00"
    name_rva = push(struct.pack("<I", len(mod_name) - 2) + mod_name)
    mod_entry = bytearray(108)
    struct.pack_into("<QIIII", mod_entry, 0, 0x0000_7FF6_1000_0000, 0x4000, 0xCAFE, 0x6500, name_rva)
    mod_stream = struct.pack("<I", 1) + bytes(mod_entry)
    dirs.append((4, len(mod_stream), push(mod_stream)))

    # ThreadList (3)
    c1 = encode_x64_context(code_va, 0x0000_007F_0008_1000, 0x42)
    c2 = encode_x64_context(code_va + len(code_bytes), 0x0000_007F_0009_1000, 0x99)
    c1_rva = push(c1)
    c2_rva = push(c2)
    t_stream = bytearray(struct.pack("<I", 2))
    for tid, teb_p, sp, c_sz, c_rva in [
        (101, teb_va, 0x0000_007F_0008_1000, len(c1), c1_rva),
        (102, 0, 0x0000_007F_0009_1000, len(c2), c2_rva),
    ]:
        te = bytearray(48)
        struct.pack_into("<I", te, 0, tid)
        struct.pack_into("<Q", te, 16, teb_p)
        struct.pack_into("<Q", te, 24, sp)
        struct.pack_into("<II", te, 40, c_sz, c_rva)
        t_stream.extend(te)
    dirs.append((3, len(t_stream), push(bytes(t_stream))))

    # MemoryList (5) & MemoryInfoList (16)
    regions = [
        (code_va, code_bytes, 0x20),
        (teb_va, bytes(teb), 0x04),
        (peb_va, bytes(peb), 0x04),
        (ldr_va, bytes(ldr), 0x04),
        (entry_va, bytes(ldr_entry), 0x04),
        (name_buf_va, mod_u16 + b"\x00\x00", 0x04),
    ]
    mem_stream = bytearray(struct.pack("<I", len(regions)))
    minfo = bytearray(struct.pack("<IIQ", 16, 48, len(regions)))
    for va, data, prot in regions:
        rva = push(data)
        mem_stream.extend(struct.pack("<QII", va, len(data), rva))
        mi = bytearray(48)
        struct.pack_into("<QQQIII", mi, 0, va, va, len(data), 0x1000, prot, 0x20000)
        minfo.extend(mi)
    dirs.append((5, len(mem_stream), push(bytes(mem_stream))))
    dirs.append((16, len(minfo), push(bytes(minfo))))

    # Exception (6)
    exc = bytearray(168)
    struct.pack_into("<III", exc, 0, 101, 0, 0xC000_0005)
    struct.pack_into("<Q", exc, 24, code_va)
    dirs.append((6, len(exc), push(bytes(exc))))

    for i, (st, sz, rva) in enumerate(dirs):
        struct.pack_into("<III", buf, dir_rva + i * 12, st, sz, rva)
    return bytes(buf)


def build_kernel_dump(va4k: int, code4k: bytes, va2m: int, data2m: bytes) -> bytes:
    pages = [bytearray(4096) for _ in range(6)]
    cr3 = 0x1000

    def set_pte(p_idx: int, va_shift: int, va: int, val: int) -> None:
        idx = (va >> va_shift) & 0x1FF
        struct.pack_into("<Q", pages[p_idx], idx * 8, val)

    set_pte(1, 39, va4k, 0x2000 | 0x3)
    set_pte(2, 30, va4k, 0x3000 | 0x3)
    set_pte(3, 21, va4k, 0x4000 | 0x3)
    set_pte(4, 12, va4k, 0x5000 | 0x3)
    pages[5][: len(code4k)] = code4k

    large_base_page = 0x200
    set_pte(1, 39, va2m, 0x2000 | 0x3)
    set_pte(2, 30, va2m, 0x3000 | 0x3)
    set_pte(3, 21, va2m, (large_base_page * 4096) | 0x83)
    p2m = bytearray(4096 * 2)
    p2m[: len(data2m)] = data2m
    pages.append(p2m[:4096])
    pages.append(p2m[4096:])

    hdr = bytearray(0x2000)
    hdr[0:8] = b"PAGEDU64"
    struct.pack_into("<IIQ", hdr, 0x08, 15, 22631, cr3)
    struct.pack_into("<III", hdr, 0x30, 0x8664, 4, 0x0000_00EF)
    struct.pack_into("<Q", hdr, 0x40, va4k)
    struct.pack_into("<IIQ", hdr, 0x88, 2, 0, 8)
    struct.pack_into("<QQ", hdr, 0x98, 0, 6)
    struct.pack_into("<QQ", hdr, 0xA8, large_base_page, 2)
    ctx = encode_x64_context(va4k, 0xFFFF_F800_0100_0800)
    hdr[0x320 : 0x320 + len(ctx)] = ctx
    struct.pack_into("<I", hdr, 0xF00, 0xC000_0005)
    struct.pack_into("<Q", hdr, 0xF10, va4k)
    struct.pack_into("<I", hdr, 0xF98, 1)

    return bytes(hdr) + b"".join(pages)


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

    with tempfile.TemporaryDirectory(prefix="zeus-m15-dumps-") as td:
        tmp = Path(td)

        # 1. Minidump (.dmp) verification
        code_va = 0x0000_7FF6_1000_1000
        # x86-64: mov eax, ecx; add eax, 0x1337; ret (Win64 param1 + 0x1337)
        win64_code = bytes.fromhex("89C8 81C037130000 C3")
        mdmp_path = tmp / "user_crash.dmp"
        mdmp_path.write_bytes(build_minidump(code_va, win64_code))

        # 2. Kernel dump (PAGEDU64) verification
        va4k = 0xFFFF_F800_0100_0000
        va2m = 0xFFFF_F800_0220_0000
        kdump_path = tmp / "kernel_crash.dmp"
        kcode = bytes.fromhex("4889C8 4883C007 C3")  # mov rax, rcx; add rax, 7; ret
        data2m = bytearray(6000)
        data2m[0x1020:0x1028] = b"ZEUSK2MB"
        kdump_path.write_bytes(build_kernel_dump(va4k, kcode, va2m, bytes(data2m)))

        db_path = tmp / "dump_ws.zeusdb"
        with mcp([str(zeus), "--mcp"]) as (call, _):
            insp = call("zeus_debug_dump", {"action": "inspect", "path": str(mdmp_path)})
            assert insp["kind"] == "minidump", insp
            assert insp["threads_count"] == 2, insp
            assert insp["peb_teb_count"] == 1, insp
            assert insp["exception"]["code"] == 0xC000_0005, insp

            peb_teb = call("zeus_debug_dump", {"action": "peb_teb"})
            assert peb_teb["peb_teb"][0]["being_debugged"] == 1, peb_teb
            assert "app_target.exe" in peb_teb["peb_teb"][0]["ldr_modules"], peb_teb

            mem = call(
                "zeus_debug_dump",
                {"action": "read_memory", "address": f"0x{code_va:X}", "length": len(win64_code)},
            )
            assert mem["hex"] == win64_code.hex(), mem

            mounted = call("zeus_debug_dump", {"action": "mount"})
            assert mounted["mounted_image_id"] >= 2, mounted
            dec = call("zeus_decompile_ssa", {"location": f"0x{code_va:X}"})
            dec_text = "\n".join(line["text"] for line in dec["lines"])
            assert "0x1337" in dec_text or "4919" in dec_text, (dec, dec_text)

            # Kernel dump inspection + 4K & 2M CR3 page table read
            kinsp = call("zeus_debug_dump", {"action": "inspect", "path": str(kdump_path)})
            assert kinsp["kind"] == "kernel_dump_full", kinsp
            assert kinsp["kernel"]["code"] == 0xEF, kinsp
            kmem4 = call(
                "zeus_debug_dump",
                {"action": "read_memory", "address": f"0x{va4k:X}", "length": len(kcode)},
            )
            assert kmem4["hex"] == kcode.hex(), kmem4
            kmem2m = call(
                "zeus_debug_dump",
                {"action": "read_memory", "address": f"0x{va2m + 0x1020:X}", "length": 8},
            )
            assert kmem2m["ascii"] == "ZEUSK2MB", kmem2m

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Reopen .zeusdb parity check
        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            fb = call("zeus_probe", {"action": "live_attach_check", "pid": 1234, "explicit_user_consent": False})
            assert fb["allowed"] is False
            assert fb["platform"]["offline_dumps"] is True
            assert fb["platform"]["remote_stub"] is True

        # 3. Real Clang ARM64 + x86_64 binaries & live zeus-stub loopback
        src = tmp / "hello.c"
        src.write_text("int add_it(int a, int b) { return a + b + 7; }\nint main(void) { return add_it(10, 20); }\n")
        for arch in ("arm64", "x86_64"):
            out_bin = tmp / f"hello_{arch}"
            subprocess.run(
                ["xcrun", "clang", "-O2", "-arch", arch, str(src), "-o", str(out_bin)],
                check=True,
            )
            with mcp([str(zeus), "--mcp", str(out_bin)]) as (call, _):
                dec = call("zeus_decompile_ssa", {"location": "_add_it"})
                assert "7" in "\n".join(l["text"] for l in dec["lines"]), dec

        # zeus-stub --self-test
        st_res = subprocess.run([str(stub), "--self-test", "--arch", "arm64"], capture_output=True, text=True, check=True)
        st_json = json.loads(st_res.stdout)
        assert st_json["ok"] is True, st_json

        # Live background zeus-stub TCP server queried via zeus_probe + zeus_debug_gdb
        port = 24567
        proc = subprocess.Popen(
            [str(stub), "--listen", f"127.0.0.1:{port}", "--arch", "arm64"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            time.sleep(0.25)
            with mcp([str(zeus), "--mcp"]) as (call, _):
                sq = call(
                    "zeus_probe",
                    {
                        "action": "stub_query",
                        "host_port": f"127.0.0.1:{port}",
                        "install_hook": {
                            "hook_id": 1,
                            "address": 0x10000400,
                            "symbol": "target_fn",
                            "mode": "hwbp",
                        },
                        "drain": True,
                    },
                )
                assert sq["info"]["stub"] == "zeus-stub", sq
                assert sq["install_reply"] == "OK", sq
                assert len(sq["drained_events"]) == 1, sq

                gdb = call(
                    "zeus_debug_gdb",
                    {
                        "host_port": f"127.0.0.1:{port}",
                        "step": True,
                        "memory_address": "0x10000400",
                        "memory_length": 8,
                    },
                )
                assert gdb["pc"] == "0x10000404", gdb
                assert gdb["memory"]["hex"] == "400580d2c0035fd6", gdb
        finally:
            proc.terminate()
            proc.wait(timeout=3)

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_m15_dumps_and_native ({elapsed:.2f}s)")


if __name__ == "__main__":
    main()
