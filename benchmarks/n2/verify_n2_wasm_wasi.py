"""Verify Phase N2 Pillar 3: Complete standalone .wasm parser, bytecode decoder, structured CFG + multi-value decompiler, type-filtered call_indirect xrefs, bulk memory, traps, and WASI Preview1 hooks."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_CLANG = Path("/opt/homebrew/opt/llvm/bin/clang")


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(v: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def name_bytes(s: str) -> bytes:
    raw = s.encode("utf-8")
    return uleb(len(raw)) + raw


def sec(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb(len(payload)) + payload


def build_test_wasm() -> bytes:
    # Types:
    # 0: (i32) -> i32  (unary)
    # 1: (i32, i32) -> i32 (binary)
    # 2: (i32, i32) -> (i32, i32) (pair)
    # 3: (i32, i32, i32, i32) -> i32 (fd_write)
    # 4: (i32, i32) -> i32 (args_sizes_get)
    # 5: (i32) -> () (proc_exit)
    # 6: () -> i32
    types = [
        b"\x60\x01\x7f\x01\x7f",
        b"\x60\x02\x7f\x7f\x01\x7f",
        b"\x60\x02\x7f\x7f\x02\x7f\x7f",
        b"\x60\x04\x7f\x7f\x7f\x7f\x01\x7f",
        b"\x60\x02\x7f\x7f\x01\x7f",
        b"\x60\x01\x7f\x00",
        b"\x60\x00\x01\x7f",
    ]
    sec_type = sec(1, uleb(len(types)) + b"".join(types))

    # Imports: 0=fd_write(3), 1=args_sizes_get(4), 2=proc_exit(5)
    imports = [
        name_bytes("wasi_snapshot_preview1") + name_bytes("fd_write") + b"\x00" + uleb(3),
        name_bytes("wasi_snapshot_preview1") + name_bytes("args_sizes_get") + b"\x00" + uleb(4),
        name_bytes("wasi_snapshot_preview1") + name_bytes("proc_exit") + b"\x00" + uleb(5),
    ]
    sec_import = sec(2, uleb(len(imports)) + b"".join(imports))

    # Defined functions 3..10
    fn_type_idxs = [0, 1, 1, 2, 6, 0, 0, 6, 6]
    sec_func = sec(3, uleb(len(fn_type_idxs)) + b"".join(uleb(t) for t in fn_type_idxs))

    # Table 0: funcref min=4
    sec_table = sec(4, b"\x01\x70\x00\x04")
    # Memory 0: min=1 max=4
    sec_mem = sec(5, b"\x01\x01\x01\x04")
    # Global 0: mut i32 = 10
    sec_global = sec(6, b"\x01\x7f\x01\x41" + sleb(10) + b"\x0b")

    # Exports
    exports = [
        ("memory", 2, 0),
        ("dispatch_and_pair", 0, 6),
        ("bad_indirect", 0, 7),
        ("bulk_mem", 0, 8),
        ("trap_div", 0, 9),
        ("trap_unreach", 0, 10),
        ("wasi_main", 0, 11),
    ]
    sec_export = sec(7, uleb(len(exports)) + b"".join(name_bytes(n) + bytes([k]) + uleb(i) for n, k, i in exports))

    # Elem: offset 0 -> [3 (unary), 4 (binary), 5 (binary)]
    sec_elem = sec(9, b"\x01\x00\x41\x00\x0b\x03\x03\x04\x05")

    def fn_body(locals_decl: bytes, code: bytes) -> bytes:
        full = locals_decl + code + b"\x0b"
        return uleb(len(full)) + full

    # f3 add_one(x) = x + 1
    b3 = fn_body(b"\x00", b"\x20\x00\x41\x01\x6a")
    # f4 sum_two(a, b) = a + b
    b4 = fn_body(b"\x00", b"\x20\x00\x20\x01\x6a")
    # f5 sub_two(a, b) = a - b
    b5 = fn_body(b"\x00", b"\x20\x00\x20\x01\x6b")
    # f6 dispatch_and_pair(x, n) -> (acc, add_one(x))
    # locals: 2: i32 (acc), 3: i32 (i)
    b6 = fn_body(
        b"\x01\x02\x7f",
        b"\x23\x00\x21\x02"  # acc = global.get 0
        + b"\x03\x40"        # loop void
        + b"\x20\x03\x20\x01\x48"  # i < n
        + b"\x04\x40"        # if void
        + b"\x20\x02\x20\x00\x20\x03\x41\x01\x11\x01\x00\x6a\x21\x02"  # acc += call_indirect(type 1, tbl 0)(x, i, slot 1)
        + b"\x20\x03\x41\x01\x6a\x21\x03"  # i += 1
        + b"\x0c\x01"        # br 1 (back to loop)
        + b"\x0b\x0b"        # end if, end loop
        + b"\x20\x02\x24\x00"  # global.set 0, acc
        + b"\x20\x02"          # push acc
        + b"\x20\x00\x41\x00\x11\x00\x00"  # push call_indirect(type 0, tbl 0)(x, slot 0)
    )
    # f7 bad_indirect(): call_indirect type=1 on slot 0 (which has type=0)
    b7 = fn_body(b"\x00", b"\x41\x05\x41\x06\x41\x00\x11\x01\x00")
    # f8 bulk_mem(addr): memory.fill(128, 0x41, 4); memory.copy(256, 128, 4); i32.load(addr)
    b8 = fn_body(
        b"\x00",
        b"\x41" + sleb(128) + b"\x41" + sleb(0x41) + b"\x41\x04\xfc\x0b\x00"
        + b"\x41" + sleb(256) + b"\x41" + sleb(128) + b"\x41\x04\xfc\x0a\x00\x00"
        + b"\x20\x00\x28\x02\x00",
    )
    # f9 trap_div(d): i32.div_s(10, d)
    b9 = fn_body(b"\x00", b"\x41\x0a\x20\x00\x6d")
    # f10 trap_unreach(): unreachable; i32.const 0
    b10 = fn_body(b"\x00", b"\x00\x41\x00")
    # f11 wasi_main(): iovec at 512 = {64, 4}; fd_write(1, 512, 1, 520); args_sizes_get(524, 528); proc_exit(7); i32.const 0
    b11 = fn_body(
        b"\x00",
        b"\x41" + sleb(512) + b"\x41" + sleb(64) + b"\x36\x02\x00"
        + b"\x41" + sleb(516) + b"\x41\x04\x36\x02\x00"
        + b"\x41\x01\x41" + sleb(512) + b"\x41\x01\x41" + sleb(520) + b"\x10\x00\x1a"
        + b"\x41" + sleb(524) + b"\x41" + sleb(528) + b"\x10\x01\x1a"
        + b"\x41\x07\x10\x02"
        + b"\x41\x00",
    )
    bodies = [b3, b4, b5, b6, b7, b8, b9, b10, b11]
    sec_code = sec(10, uleb(len(bodies)) + b"".join(bodies))
    sec_data = sec(11, b"\x01\x00\x41" + sleb(64) + b"\x0b\x04Hi!\n")

    # Custom "name" section naming functions 3,4,5
    fn_names = [(3, "add_one"), (4, "sum_two"), (5, "sub_two")]
    name_sub1 = uleb(len(fn_names)) + b"".join(uleb(i) + name_bytes(n) for i, n in fn_names)
    sec_name = sec(0, name_bytes("name") + b"\x01" + uleb(len(name_sub1)) + name_sub1)

    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_import + sec_func + sec_table + sec_mem + sec_global + sec_export + sec_elem + sec_code + sec_data + sec_name


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_wasm_") as tmp:
        tmp_dir = Path(tmp)
        wasm_path = tmp_dir / "n2_full.wasm"
        wasm_path.write_bytes(build_test_wasm())

        # Also compile real C -> wasm32-unknown-wasi object with Homebrew LLVM 23 clang
        c_path = tmp_dir / "kernel.c"
        c_obj = tmp_dir / "kernel.o"
        c_path.write_text(
            "int wasm_fib(int n) { int a=0, b=1; for(int i=0;i<n;i++){int t=a+b; a=b; b=t;} return a; }\n"
        )
        subprocess.run([str(LLVM_CLANG), "--target=wasm32-wasip1", "-O2", "-c", str(c_path), "-o", str(c_obj)], check=True)

        with mcp([str(zeus), "--mcp", str(c_obj)]) as (call, _):
            ov_c = call("zeus_overview", {})
            assert ov_c["architecture"].lower() == "wasm", ov_c
            assert ov_c["wasm_module"] is not None
            entry_addr = ov_c["entry"]["address"]
            r_fib = call("zeus_emulate", {"location": entry_addr, "registers": {"r0": 10}})
            assert r_fib["unlifted_steps"] == 0 and r_fib["return_value_dec"] == 55, r_fib

        with mcp([str(zeus), "--mcp", str(wasm_path)]) as (call, _):
            ov = call("zeus_overview", {})
            assert ov["architecture"].lower() == "wasm", ov
            wm = ov["wasm_module"]
            assert wm is not None and len(wm["imports"]) == 3 and wm["tables"][0]["populated_slots"] == 3, wm

            # Structured SSA decompilation checks
            dec_pair = call("zeus_decompile_ssa", {"location": "dispatch_and_pair"})
            txt_pair = "\n".join(line.get("text", "") for line in dec_pair.get("lines", []))
            assert txt_pair and "unlifted(" not in txt_pair, dec_pair
            assert "while" in txt_pair or "for" in txt_pair or "call_indirect" in txt_pair, txt_pair
            assert "candidates:" in txt_pair, f"Expected type-filtered indirect call candidates: {txt_pair}"

            dec_bulk = call("zeus_decompile_ssa", {"location": "bulk_mem"})
            txt_bulk = "\n".join(line.get("text", "") for line in dec_bulk.get("lines", []))
            assert "memset(" in txt_bulk and "memcpy(" in txt_bulk, txt_bulk

            dec_unr = call("zeus_decompile_ssa", {"location": "trap_unreach"})
            txt_unr = "\n".join(line.get("text", "") for line in dec_unr.get("lines", []))
            assert "__builtin_trap();" in txt_unr, txt_unr

            # Type-filtered indirect xrefs: dispatch_and_pair (0x1000001D..0x10000051) calls sum_two via call_indirect at 0x10000032 (plus bad_indirect at 0x10000059)
            refs_sum = call("zeus_references", {"location": "sum_two", "direction": "incoming"})
            assert refs_sum.get("total") == 2 and any(
                0x1000001D <= int(item["from"]["address"], 16) < 0x10000051
                for item in refs_sum.get("items", [])
            ), refs_sum

            # Emulate multi-value + loop + call_indirect + global
            r_pair = call("zeus_emulate", {"location": "dispatch_and_pair", "registers": {"r0": 3, "r1": 2}})
            assert r_pair["unlifted_steps"] == 0, r_pair
            assert r_pair["multi_value_returns"] == [17, 4], r_pair

            # Type mismatch indirect call trap
            r_bad = call("zeus_emulate", {"location": "bad_indirect"})
            assert "type mismatch" in str(r_bad["stop_reason"]), r_bad

            # Bulk memory fill + copy -> 0x41414141 & OOB trap
            r_bulk = call("zeus_emulate", {"location": "bulk_mem", "registers": {"r0": 256}})
            assert r_bulk["unlifted_steps"] == 0 and r_bulk["return_value_dec"] == 0x41414141, r_bulk

            r_oob = call("zeus_emulate", {"location": "bulk_mem", "registers": {"r0": 0x10000}})
            assert "out of bounds" in str(r_oob["stop_reason"]), r_oob

            # Div by zero & unreachable traps
            r_div = call("zeus_emulate", {"location": "trap_div", "registers": {"r0": 0}})
            assert "divide by zero" in str(r_div["stop_reason"]), r_div

            r_unr = call("zeus_emulate", {"location": "trap_unreach"})
            assert "unreachable" in str(r_unr["stop_reason"]), r_unr

            # WASI Preview1 hooks
            r_wasi = call("zeus_emulate", {"location": "wasi_main"})
            assert r_wasi["unlifted_steps"] == 0, r_wasi
            assert r_wasi["wasi_exit_code"] == 7, r_wasi
            assert r_wasi["wasi_stdout"] == "Hi!\n", r_wasi

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n2_wasm_wasi: clang_wasm_fib=55 multi_value=[17,4] wasi_stdout='Hi!\\n' traps=4/4 elapsed={elapsed:.2f}s")


if __name__ == "__main__":
    main()
