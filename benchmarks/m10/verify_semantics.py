"""Check fixture ground truth against HoZ, first from the file and then from its index."""

import argparse
import ctypes
from pathlib import Path
import struct
import subprocess
import tempfile

from hoz_probe import mcp


OUT = 0x600000002000
LEFT = 0x600000003000
RIGHT = 0x600000004000
MASK64 = (1 << 64) - 1


def run(call, name, registers, *, memory=(), expected=None, writes=False):
    args = {
        "location": name,
        "registers": registers,
        "memory": [{"address": hex(address), "hex": data.hex()} for address, data in memory],
    }
    if writes:
        args["write_page"] = {"limit": 20}
    result = call("zeus_emulate", args)
    assert "Returned" in result["stop_reason"], (name, registers, result)
    assert result["unlifted_steps"] == 0, (name, registers, result)
    if expected is not None:
        assert result["return_value_dec"] == expected, (name, registers, result, expected)
    return result


def verify_c(call, x86, expect_table):
    first, second, third = ("rdi", "rsi", "rdx") if x86 else ("x0", "x1", "x2")
    count = 0
    for a, b in [
        ((0xffffffff, 30, 70, 0xfffffff5), (1, 22, 0xffffffff, 41)),
        ((5, 0xffffffff, 1, 400), (0xffffffff, 2, 0, 100)),
    ]:
        result = run(call, "_m10_vector", {first: OUT, second: LEFT, third: RIGHT},
                     memory=[(LEFT, struct.pack("<4I", *a)), (RIGHT, struct.pack("<4I", *b))],
                     writes=True)
        expected = tuple(((x + y) & 0xffffffff) ^ m for x, y, m in zip(a, b, (1, 16, 256, 4096)))
        write = next(item for item in result["written_ranges"]["items"] if int(item["address"], 16) == OUT)
        assert write["length"] == 16 and not write["truncated"], write
        assert struct.unpack("<4I", bytes.fromhex(write["hex"])) == expected, (write, expected)
        count += 1
    cases = {14: -75, 15: 60, 16: 114, 17: -75, 18: -1, 19: 23}
    for mode in (-1, 13, *cases, 20, 2**31 - 1):
        run(call, "_m10_switch", {first: mode & 0xffffffff, second: 10},
            expected=cases.get(mode, -1) & 0xffffffff)
        count += 1
    if expect_table:
        output = call("zeus_decompile_ssa", {"location": "_m10_switch", "hir_page": {"limit": 64}})
        regions = [node["node"]["header"] for node in output["hir"]["statements"]["items"]
                   if node["node"]["kind"] == "region"]
        table = next(region for region in regions if region["kind"] == "switch")
        assert (table["bounds"]["first_case"], table["bounds"]["last_case"]) == (14, 19), table
        assert sorted(value for region in regions if region["kind"] == "case" for value in region["values"]) == list(cases)
        assert any(region.get("values") == [14, 17] for region in regions)
        [default] = [region for region in regions if region.get("is_default")]
        assert default["target"] == table["bounds"]["out_of_range_target"], default
        assert default["values"] == [18], default
        assert sum(region["kind"] == "switch" for region in regions) == 1
        assert not any("goto " in line["text"] for line in output["lines"]), output
        count += 7
    for name, expected, inputs, return_range, call_ranges in [
        ("_m10_range", lambda n: ((n & 255) + 89) * 2, (0, 255, 256, 0xffffffff),
         (178, 688), [(89, 344)]),
        ("_m10_specialized", lambda n: (n & 63) + ((n >> 6) & 7), (0, 63, 64, MASK64),
         (0, 70), [(0, 63), (0, 7)]),
    ]:
        for number in inputs:
            run(call, name, {first: number}, expected=expected(number))
            count += 1
        flow = call("zeus_decompile_ssa", {"location": name, "range_page": {"limit": 10}})["value_flow"]
        assert flow["normal_return"] == dict(zip(("min", "max"), return_range)), flow
        assert [(item["result"]["min"], item["result"]["max"]) for item in flow["call_results"]["items"]] == call_ranges, flow
        assert not flow["budget_exhausted"], flow
        count += 3
    if x86:
        for a, b in ((1, 2), (3, 2), (3, 3), (0xffffffff, 0)):
            for choose in (0, 1):
                run(call, "_m10_flag_join", {first: a, second: b, third: choose},
                    expected=int(a < b if choose else b < a))
                count += 1
        for a, b in ((0, 0), (1, 2), (0xffffffff, 1), (0xffffffff, 0xffffffff), (0x80000000, 0x80000000)):
            run(call, "_m10_carry", {first: a, second: b}, expected=int(a + b > 0xffffffff))
            count += 1
        for base, high in ((0x1122334455667788, 0xaa), (MASK64, 0), (0, 0xff), (0x2233, 0x12345678)):
            byte = high & 255
            expected = (base & ~65535) | (byte << 8) | ((base & 0xf0) ^ byte)
            run(call, "_m10_subregister", {first: base, second: high}, expected=expected)
            count += 1
        for a, b, expected in ((1.0, 2.0, 0), (2.0, 1.0, 0), (2.0, 2.0, 0),
                               (float("nan"), 1.0, 1), (1.0, float("nan"), 1)):
            raw = lambda number: struct.unpack("<Q", struct.pack("<d", number))[0]
            run(call, "_m10_unordered", {"xmm0": raw(a), "xmm1": raw(b)}, expected=expected)
            count += 1
        unordered = call("zeus_decompile_ssa", {"location": "_m10_unordered", "hir_page": {"limit": 8}})
        assert [param["register"] for param in unordered["hir"]["parameters"]] == ["xmm0", "xmm1"], unordered
        count += 1
    return count


def verify_abi(call, x86):
    gp0, gp1, fp0, fp1 = ("rdi", "rsi", "xmm0", "xmm1") if x86 else ("x0", "x1", "v0", "v1")
    float32, float64 = ({"kind": "concrete", "value": {"Float": {"bits": n}}} for n in (32, 64))

    def decompile(name):
        return call("zeus_decompile_ssa", {"location": name, "hir_page": {"limit": 64}})

    def text(output):
        return "\n".join(line["text"] for line in output["lines"])

    def register_types(output):
        return {param["register"]: param["ty"] for param in output["hir"]["parameters"]}

    def raw_float(number):
        return struct.unpack("<I", struct.pack("<f", number))[0]

    def raw_double(number):
        return struct.unpack("<Q", struct.pack("<d", number))[0]

    entry = decompile("_m10_mix_entry")
    leaf = decompile("_m10_mix_leaf")
    for row, first, second in ((entry, float32, float64), (leaf, float64, float32)):
        result = row["hir"]
        assert result["return_type"] == float64, row
        assert result["return_evidence"] == {"kind": "register_definition", "register": fp0}, row
        assert result["parameter_order"] == "unresolved_between_banks", row
        assert register_types(row)[fp0] == first and register_types(row)[fp1] == second, row
    assert "ABI register order" in text(entry), entry
    assert "0.25f" in text(leaf) if not x86 else "*(float *)&g_" in text(leaf), leaf
    scratch = decompile("_m10_fp_scratch")
    assert scratch["hir"]["return_type"] != float64, scratch
    assert "*(double *)" in text(scratch), scratch

    for step, count, value, key, expected in (
        (0.25, 7, 3.0, 7, 18.0),
        (0.125, 7, 3.0, 7, 36.0),
        (0.25, 0xffffffff, -2.5, 0x100000000, 25.0),
        (float("nan"), 7, 3.0, 7, 18.0),
    ):
        emulated = run(call, "_m10_mix_entry", {
            gp0: count, gp1: key, fp0: raw_float(step), fp1: raw_double(value),
        })
        assert emulated["registers"][fp0] == raw_double(expected), (emulated, expected)

    void = decompile("_m10_store_void")
    identity = decompile("_m10_store_identity")
    assert void["hir"]["return_type"] == {"kind": "unknown"}, void
    assert void["hir"]["return_evidence"]["kind"] == (
        "caller_discard" if x86 else "unresolved"
    ), void
    if not x86:
        assert identity["hir"]["return_evidence"] == void["hir"]["return_evidence"], identity

    declarations = Path(__file__).with_name("abi.h").read_text().splitlines()
    [leaf_declaration] = [line for line in declarations if " m10_mix_leaf(" in line]
    call("zeus_types", {"action": "load", "header": leaf_declaration})
    partially_declared = decompile("_m10_mix_entry")
    assert partially_declared["hir"]["return_type"] == float64, partially_declared
    assert not partially_declared["hir"]["declared_signature"], partially_declared
    assert "ABI register order" not in text(partially_declared), partially_declared

    call("zeus_types", {"action": "load", "header": "\n".join(declarations)})
    declared = decompile("_m10_mix_entry")
    assert declared["hir"]["parameter_order"] == "declared", declared
    assert [param["register"] for param in declared["hir"]["parameters"]] == [fp0, gp0, fp1, gp1], declared
    assert "_m10_mix_leaf(count, x, step, key)" in text(declared), declared
    void = decompile("_m10_store_void")
    identity = decompile("_m10_store_identity")
    assert void["hir"]["return_type"] == {"kind": "concrete", "value": "Void"}, void
    assert "return;" in text(void) and "return out;" in text(identity), (void, identity)
    return 26 if x86 else 27


def verify_cpp(call):
    definite = call("zeus_decompile_ssa", {"location": "_m10_concrete", "virtual_page": {"limit": 8}})
    [dispatch] = definite["virtual_calls"]["items"]
    assert dispatch["class"] == "Direct" and dispatch["slot_offset"] == 0 and dispatch["through_call"], definite
    generic = call("zeus_decompile_ssa", {"location": "_m10_virtual", "virtual_page": {"limit": 8}})
    assert generic["virtual_calls"]["items"] == [] and generic["call_graph"]["unresolved_indirect_calls"] == 1, generic
    for value in (0, 7, 0x1122334455667788):
        run(call, "_m10_concrete", {"x0": value}, expected=value)
    return 5 + verify_eh(call)


def verify_eh(call):
    eh = call("zeus_decompile_ssa", {"location": "_m10_exception", "exception_page": {"limit": 8}})
    [site] = eh["hir"]["exception_sites"]["items"]
    assert site["catches"][0]["type_name"] == "long", site
    lines = [line["text"] for line in eh["lines"]]
    assert any("catch (long)" in line for line in lines), lines
    assert any("exception_object" in line for line in lines), lines
    return 3


def verify_zstd(call, path):
    zstd = ctypes.CDLL(str(path))
    zstd.ZSTD_compressBound.argtypes = [ctypes.c_size_t]
    zstd.ZSTD_compressBound.restype = ctypes.c_size_t
    zstd.ZSTD_compress.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p, ctypes.c_size_t, ctypes.c_int]
    zstd.ZSTD_compress.restype = ctypes.c_size_t
    zstd.ZSTD_getFrameContentSize.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
    zstd.ZSTD_getFrameContentSize.restype = ctypes.c_uint64
    count = 0
    for payload in (b"sensor readings: 7211", b"wind and temperature" * 439, b""):
        dest = ctypes.create_string_buffer(zstd.ZSTD_compressBound(len(payload)))
        size = zstd.ZSTD_compress(dest, len(dest), payload, len(payload), 1)
        frame = dest.raw[:size]
        expected = zstd.ZSTD_getFrameContentSize(frame, size)
        assert expected == len(payload), (size, expected)
        run(call, "_ZSTD_getFrameContentSize", {"x0": LEFT, "x1": size},
            memory=[(LEFT, frame)], expected=expected)
        count += 1
    return count


def verify_lz4(call, path):
    lz4 = ctypes.CDLL(str(path))
    lz4.LZ4_compressBound.argtypes = [ctypes.c_int]
    lz4.LZ4_compress_default.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    lz4.LZ4_decompress_safe.argtypes = [ctypes.c_char_p, ctypes.c_void_p, ctypes.c_int, ctypes.c_int]
    payloads = (b"a", b"windspeed:16;" * 13, bytes(range(120)), b"local fixture" * 16)
    for payload in payloads:
        compressed = ctypes.create_string_buffer(lz4.LZ4_compressBound(len(payload)))
        size = lz4.LZ4_compress_default(payload, compressed, len(payload), len(compressed))
        assert size > 0, size
        block = compressed.raw[:size]
        native = ctypes.create_string_buffer(len(payload))
        length = lz4.LZ4_decompress_safe(block, native, size, len(native))
        assert length == len(payload) and native.raw == payload, (length, native.raw)
        result = run(call, "_LZ4_decompress_safe", {"x0": LEFT, "x1": OUT, "x2": size, "x3": len(payload)},
                     memory=[(LEFT, block)], expected=length, writes=True)
        write = next(item for item in result["written_ranges"]["items"] if int(item["address"], 16) == OUT)
        assert write["length"] == length and bytes.fromhex(write["hex"]) == native.raw, write
    return len(payloads)


def both(zeus, binary, verify):
    with tempfile.TemporaryDirectory(prefix="hoz-m10-index-") as root:
        index = Path(root) / "fixture.zeusdb"
        subprocess.run([zeus, "index", "--output", index, binary], check=True, stdout=subprocess.DEVNULL)
        for target in ([binary], ["--project", index]):
            with mcp([zeus, "--mcp", *target]) as (call, _):
                count = verify(call)
                mode = "indexed" if target[0] == "--project" else "direct"
                print(f"{binary.name} {mode}: {count} checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--zstd", type=Path)
    parser.add_argument("--lz4", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(), args.fixtures.resolve()
    for name, x86, expect_table in (("semantics-arm64", False, False),
                                    ("semantics-arm64-table", False, True),
                                    ("semantics-x86_64", True, True)):
        binary = fixtures / name
        subprocess.run(["arch", "-x86_64", binary] if x86 else [binary], check=True)
        both(zeus, binary, lambda call: verify_c(call, x86, expect_table))
    for name, x86 in (("abi-arm64", False), ("abi-x86_64", True)):
        binary = fixtures / name
        subprocess.run(["arch", "-x86_64", binary] if x86 else [binary], check=True)
        both(zeus, binary, lambda call: verify_abi(call, x86))
    cpp = fixtures / "cpp-arm64"
    subprocess.run([cpp], check=True)
    both(zeus, cpp, verify_cpp)
    cpp_o0 = fixtures / "cpp-arm64-O0"
    subprocess.run([cpp_o0], check=True)
    both(zeus, cpp_o0, verify_eh)
    if args.zstd:
        zstd = args.zstd.resolve(strict=True)
        both(zeus, zstd, lambda call: verify_zstd(call, zstd))
    if args.lz4:
        lz4 = args.lz4.resolve(strict=True)
        both(zeus, lz4, lambda call: verify_lz4(call, lz4))


if __name__ == "__main__":
    main()
