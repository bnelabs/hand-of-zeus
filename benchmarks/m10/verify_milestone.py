"""Verify the extended M10 fixtures directly and through a persistent project."""

import argparse
from hashlib import sha256
from pathlib import Path
import shutil
import struct
import subprocess
import tempfile

from hoz_probe import McpToolError, mcp
from verify_semantics import LEFT, OUT, RIGHT, both, run


SUM_PROTOTYPE = "long long m10_sum8(long long a, long long b, long long c, long long d, long long e, long long f, long long g, long long h);"
VARIADIC_PROTOTYPE = "long long m10_variadic(int tag, ...);"
FP_TARGET = "_m10_fingerprint_target"


def decompile(call, location, **opts):
    return call("zeus_decompile_ssa", {
        "location": location, "hir_page": {"limit": 64}, **opts,
    })


def lines(result):
    return "\n".join(line["text"] for line in result["lines"])


def verify_abi(call, win):
    prefix = "" if win else "_"
    callee, caller = (prefix + name for name in ("m10_sum8", "m10_sum_entry"))
    expected_offsets = [40, 48, 56, 64] if win else [8, 16]
    sum_call = f"{callee}(arg0, 0xB, 0xD, 0x11, 0x13, 0x17, 0x1D, 0x1F)"
    for declared in (False, True):
        if declared:
            call("zeus_types", {"action": "load", "header": SUM_PROTOTYPE + VARIADIC_PROTOTYPE})
        result = decompile(call, callee)["hir"]
        assert result["declared_signature"] == declared, result
        assert [p["stack_offset"] for p in result["parameters"] if "stack_offset" in p] == expected_offsets, result
        assert sum_call in lines(decompile(call, caller)), sum_call
    run(call, caller, {"rcx" if win else "rdi": 9}, expected=823)
    if win:
        result = decompile(call, "m10_variadic_entry")
        assert "m10_variadic(arg0, xmm1, arg2, xmm3)" in lines(result), result
        stacked = lines(decompile(call, "m10_variadic_stack_entry"))
        assert any("m10_variadic(" in line and line.count(",") == 5 for line in stacked.splitlines()), stacked
        result = stack_runtime(call)
        assert result["stop_reason"] == {"Exited": 0} and result["unlifted_steps"] == 0, result
    return 10 if win else 7


def stack_runtime(call):
    return call("zeus_emulate", {"location": call("zeus_overview", {})["entry"]["address"]})


def verify_x86(call):
    assert verify_abi(call, False) == 7
    [layout] = decompile(call, "_m10_callback_field")["hir"]["aggregate_layouts"]
    assert [(f["offset"], f.get("callable", False)) for f in layout["fields"]] == [(0, False), (8, True)], layout
    for mode, expected in ((0, 21), (1, 32), (2, 43), (3, 91), (0xffffffff, 91)):
        run(call, "_m10_switch_taken", {"rdi": mode}, expected=expected)
    switch = lines(decompile(call, "_m10_switch_taken"))
    assert "switch (arg0)" in switch and "default:" in switch and "goto " not in switch, switch

    a = (0xffffffff, 1, 3, 4, 9, 16, 0x80000000, 32)
    b = (1, 0xffffffff, 7, 8, 3, 5, 0x80000000, 8)
    packed = lambda words: struct.pack("<8I", *words)
    for fn in ("_m10_vector256", "_m10_vector_aliasing"):
        result = run(call, fn, {"rdi": OUT, "rsi": LEFT, "rdx": RIGHT},
                     memory=((LEFT, packed(a)), (RIGHT, packed(b))), expected=0, writes=True)
        [write] = result["written_ranges"]["items"]
        observed = bytes.fromhex(write["hex"])
        if fn == "_m10_vector256":
            all_lanes = tuple(((x + y) & 0xffffffff) ^ x for x, y in zip(a, b))
            expected = packed(all_lanes) + packed(all_lanes[:4] + (0,) * 4)
        else:
            expected = packed((0,) * 4 + a[4:]) + bytes(32)
        assert int(write["address"], 16) == OUT and observed == expected, (write, expected)
    for a, b in (
        ((0x80000000, 1, 0xffffffff, 4, 5, 6, 0x7fffffff, 8),
         (1, 1, 4, 0, 6, 4, 9, 0x80000000)),
        ((1, 2, 3, 4, 5, 6, 7, 8), (2, 1, 4, 3, 6, 5, 8, 7)),
    ):
        result = run(call, "_m10_packed_shuffle", {"rdi": OUT, "rsi": LEFT, "rdx": RIGHT},
                     memory=((LEFT, packed(a)), (RIGHT, packed(b))), expected=1, writes=True)
        [write] = result["written_ranges"]["items"]
        shuffled = tuple(a[i ^ 1] for i in range(8))
        signed = lambda word: word ^ 0x80000000
        masks = lambda predicate: tuple(0xffffffff if predicate(x, y) else 0
                                        for x, y in zip(shuffled, b))
        expected = b"".join((
            packed(a[:4][::-1] + a[4:]), packed(shuffled), packed((a[3],) * 4 + (0,) * 4),
            packed(masks(lambda x, y: signed(x) > signed(y))), packed(masks(lambda x, y: x == y)),
        ))
        assert int(write["address"], 16) == OUT and bytes.fromhex(write["hex"]) == expected, result
    shuffle = lines(decompile(call, "_m10_packed_shuffle"))
    assert "vector_shuffle_u32_b1" in shuffle and "vector_cmpgt_i32" in shuffle, shuffle
    for number, index in ((0, 0), (1, 0), (0, 127), (1 << 63, 127)):
        bit = 1 << (index % 64)
        result = run(call, "_m10_bit_effects", {"rdi": number, "rsi": index, "rdx": OUT},
                     expected=number | bit, writes=True)
        [write] = result["written_ranges"]["items"]
        assert bytes.fromhex(write["hex"]) == bytes((bool(number & bit), 1, 1, 0)), write
    base = RIGHT + 24
    words = (0, (1 << 63), 2, 0, 1, 0, 7)
    for index in (-130, -65, -64, -1, 0, 63, 64, 131):
        slot, bit = divmod(index, 64)
        mask = 1 << bit
        previous = words[3 + slot]
        result = run(call, "_m10_bit_memory", {"rdi": base, "rsi": index % (1 << 64), "rdx": OUT},
                     memory=((RIGHT, struct.pack("<7Q", *words)),), expected=0, writes=True)
        writes = {int(w["address"], 16): bytes.fromhex(w["hex"]) for w in result["written_ranges"]["items"]}
        assert writes == {OUT: bytes((bool(previous & mask), 1, 1, 1)),
                          base + slot * 8: struct.pack("<Q", previous | mask)}, writes
    for index in (-33, -17, -1, 0, 9, 31, 32):
        memory = bytes.fromhex("807ffe7fed87678980807f7755aa33441133ee55aa99664422ccff3300775566")
        start = 12
        def addressed_bit(index, width):
            slot, bit = divmod(index, 8 * width)
            offset = start + slot * width
            return (int.from_bytes(memory[offset:offset + width], "little") >> bit) & 1
        result = run(call, "_m10_bit_memory_widths",
                     {"rdi": RIGHT + start, "rsi": index % (1 << 64), "rdx": OUT},
                     memory=((RIGHT, memory),), expected=0, writes=True)
        [write] = result["written_ranges"]["items"]
        expected = bytes((addressed_bit(index, 2), addressed_bit(index, 4), addressed_bit(47, 8)))
        assert int(write["address"], 16) == OUT and bytes.fromhex(write["hex"]) == expected, result
    return 38


def check_windows(call, location, expected, phases=(), **opts):
    result = call("zeus_emulate", {"location": location, "exception_page": {"limit": 32}, **opts})
    assert result["stop_reason"] == expected and result["unlifted_steps"] == 0, result
    assert not result["exception_events_truncated"], result
    events = result["exception_events"]["items"]
    assert [event["phase"] for event in events] == list(phases), events
    return result, events


def verify_loader(call, dependency_dirs=(), expected=70730):
    result, _ = check_windows(call, "m10_loader_result", {"Returned": expected},
                              load_dependencies=True, dependency_dirs=list(map(str, dependency_dirs)))
    modules = result["modules"]
    assert {module["name"] for module in modules} == {"leaf.dll", "facade.dll"}, modules
    assert len({module["loaded_base"] for module in modules}) == 2, modules
    assert all(module["loaded_base"] != module["preferred_base"] for module in modules), modules
    return 4


def verify_loader_tls(zeus, loader):
    def run(call, expected, exit_status):
        entry = call("zeus_overview", {})["entry"]["address"]
        check_windows(call, entry, {"Exited": exit_status}, load_dependencies=True)
        return verify_loader(call, expected=expected) + 1

    both(zeus, loader / "importless-tls/windows-loader.exe",
         lambda call: run(call, 10130, 10130))

    # Keep the IAT directory and remove the import directory in a copy of
    # the control DLL. The callback still runs with zero parsed imports.
    with tempfile.TemporaryDirectory(prefix="hoz-m10-iat-only-") as root:
        root = Path(root)
        for filename in ("windows-loader.exe", "facade.dll"):
            shutil.copyfile(loader / filename, root / filename)
        leaf = bytearray((loader / "leaf.dll").read_bytes())
        pe_offset, = struct.unpack_from("<I", leaf, 0x3C)
        optional = pe_offset + 24
        assert leaf[pe_offset:pe_offset + 4] == b"PE\0\0"
        assert struct.unpack_from("<H", leaf, optional) == (0x20B,)
        directories = optional + 112
        assert all(struct.unpack_from("<II", leaf, directories + 12 * 8))
        struct.pack_into("<II", leaf, directories + 8, 0, 0)
        (root / "leaf.dll").write_bytes(leaf)
        both(zeus, root / "windows-loader.exe", lambda call: run(call, 70730, 0))


def verify_loader_search(call, search):
    first, second = search / "first", search / "second"
    for ordered, expected in (((first, second), 70730), ((second, first), 90930)):
        result, _ = check_windows(call, "m10_loader_result", {"Returned": expected},
                                  load_dependencies=True, dependency_dirs=list(map(str, ordered)))
        modules = {module["name"]: module["sha256"] for module in result["modules"]}
        assert modules == {
            "leaf.dll": sha256((ordered[0] / "leaf.dll").read_bytes()).hexdigest(),
            "facade.dll": sha256((second / "facade.dll").read_bytes()).hexdigest(),
        }, modules
    result, _ = check_windows(call, "m10_loader_result", {"Returned": 90930},
                              load_dependencies=True, dependency_dirs=[str(first), str(second)],
                              modules=[str(second / "leaf.dll")])
    leaf = next(module for module in result["modules"] if module["name"] == "leaf.dll")
    assert leaf["sha256"] == sha256((second / "leaf.dll").read_bytes()).hexdigest(), result
    return 6


def verify_static_tls(call, with_dll):
    entry = call("zeus_overview", {})["entry"]["address"]
    expected = 192234 if with_dll else 192000
    result, _ = check_windows(
        call, "m10_tls_read", {"Returned": expected}, load_dependencies=True,
        registers={"gs_base": "0x200000"},
    )
    assert result["registers"]["gs_base"] == 0x200000, result
    check_windows(call, entry, {"Exited": 0}, load_dependencies=True)
    if with_dll:
        [module] = result["modules"]
        assert module["name"] == "tls-leaf.dll", module
        assert module["preferred_base"] != module["loaded_base"], module
    else:
        assert "modules" not in result, result
        check_windows(call, "m10_tls_read", {"Returned": 0})
    return 4


def verify_fault(call, kind):
    method = "m10_ud2_resume" if kind == "ud2" else "m10_chain_resume"
    expected = 124 if kind == "ud2" else 78
    phases = ("raise", "filter", "continue") if kind == "ud2" else ("raise", "catch")
    _, events = check_windows(call, method, {"Returned": expected}, phases)
    assert {event["code"] for event in events} == {"0xC000001D"}, events
    assert events[-1]["target"]["address"] != events[0]["location"]["address"], events
    return 4


def verify_split_unwind(call):
    resume = ("raise", "filter", "continue")
    handle = ("raise", "filter", "cleanup", "catch")
    entry = call("zeus_overview", {})["entry"]["address"]
    check_windows(call, entry, {"Exited": 0}, resume + handle)
    _, resumed = check_windows(
        call, "m10_split_resume", {"Returned": 185}, resume, registers={"rcx": 0},
    )
    _, handled = check_windows(
        call, "m10_split_resume", {"Returned": 218}, handle, registers={"rcx": 1},
    )
    assert resumed[1]["disposition"] == -1 and handled[1]["disposition"] == 1
    assert {event["code"] for event in resumed + handled} == {"0xC000001D"}
    fault = handled[0]["location"]["address"]
    catch = handled[-1]["target"]["address"]
    continued = resumed[-1]["target"]["address"]
    assert int(catch, 16) < int(fault, 16) and int(continued, 16) < int(fault, 16)
    result = decompile(call, fault, exception_page={"limit": 16})
    hir = result["hir"]
    cleanup_site, catch_site = hir["exception_sites"]["items"]
    assert cleanup_site["mechanism"]["kind"] == "windows_finally"
    assert cleanup_site["landing_pad"] == handled[2]["target"]
    assert catch_site["mechanism"]["kind"] == "windows_except"
    assert catch_site["landing_pad"] == handled[3]["target"]
    assert catch_site["start"]["address"] == fault
    [transfer] = [item for item in hir["statements"]["items"]
                  if item["node"]["kind"] == "windows_seh_transfer"]
    assert transfer["location"]["address"] == fault
    assert transfer["node"]["target"] == int(catch, 16)
    assert transfer["node"]["filter"] == int(handled[1]["target"]["address"], 16)
    assert "Win64 SEH filter" in lines(result)
    for event in handled[1:3]:
        target = event["target"]["address"]
        funclet = decompile(call, target)
        assert funclet["address"] == target and funclet["lines"], funclet
    return 10


def verify_xmm(call):
    entry = call("zeus_overview", {})["entry"]["address"]
    phases = ("raise", "filter", "continue")
    check_windows(call, entry, {"Exited": 0}, phases)
    result, events = check_windows(
        call, "m10_xmm_resume", {"Returned": 124}, phases,
        registers={"rcx": OUT}, write_page={"limit": 12},
    )
    assert events[0]["code"] == "0xC000001D" and events[1]["disposition"] == -1
    output = next(write for write in result["written_ranges"]["items"] if int(write["address"], 16) == OUT)
    assert bytes.fromhex(output["hex"]) == struct.pack("<2Q", 0x7654321098ABCDEF, 0), output
    return 4


def verify_throwing_copy(call):
    for position, phases in enumerate((
        ("raise", "catch", "raise", "cleanup", "resume", "rethrow", "catch", "resume"),
        ("raise", "catch", "resume", "raise", "cleanup", "raise", "catch", "resume"),
    )):
        _, events = check_windows(call, "m10_exceptionptr_throwing_copy", {"Returned": 0},
                                  phases, registers={"rcx": position})
        assert events[-2]["thrown_type"] == "int", events
    return 6


def verify_elf(call):
    result = decompile(call, "m10_elf_cleanup", exception_page={"limit": 8})
    [site] = result["hir"]["exception_sites"]["items"]
    assert site["type_filters"] == [0] and site["catches"] == [], site
    assert site["mechanism"]["kind"] == "itanium" and "cleanup {" in lines(result), result
    return 2


def verify_context(call):
    result = decompile(call, "_m10_concrete_branch", virtual_page={"limit": 16})
    [dispatch] = result["virtual_calls"]["items"]
    assert dispatch["class"] == "Direct" and dispatch["through_call"] and dispatch["slot_offset"] == 0, dispatch
    for pick in (0, 1):
        run(call, "_m10_concrete_branch", {"x0": 81, "x1": pick}, expected=81)
    return 3


def verify_types(zeus, fixtures):
    original, updated = (fixtures / name for name in ("abi-x86_64", "abi-padded"))
    with tempfile.TemporaryDirectory(prefix="hoz-m10-types-") as root:
        root = Path(root)
        pack = root / "work.ztypes"
        with mcp([zeus, "--mcp", original]) as (call, _):
            result = call("zeus_types", {"action": "save_pack", "path": str(pack),
                                        "header": "int m10_fingerprint_source(int input);"})
            assert result["schema_version"] == 3 and result["fingerprint_count"] == 1, result
        with mcp([zeus, "--mcp", updated]) as (call, _):
            changed = decompile(call, FP_TARGET, type_pack=str(pack))
            assert changed["matched_prototype"]["normalized"] and "return v0;" in lines(changed), changed
            assert not decompile(call, "_m10_fingerprint_other", type_pack=str(pack)).get("matched_prototype")

        project = root / "indexed.zeusdb"
        subprocess.run([zeus, "index", "--output", project, updated], check=True, stdout=subprocess.DEVNULL)
        args = [zeus, "--mcp", "--project", project]
        with mcp(args) as (a, _), mcp(args) as (b, _):
            assert not decompile(b, FP_TARGET).get("matched_prototype")
            a("zeus_types", {"action": "load_pack", "path": str(pack)})
            a("zeus_types", {"action": "save_project"})
            try:
                b("zeus_types", {"action": "save_project"})
            except McpToolError as error:
                assert "Reload the saved types" in str(error), error
            else:
                raise AssertionError("A stale session overwrote the committed project types")
            b("zeus_types", {"action": "reload_project"})
            assert decompile(b, FP_TARGET)["matched_prototype"] == changed["matched_prototype"]
        with mcp(args) as (reopened, _):
            assert decompile(reopened, FP_TARGET)["matched_prototype"] == changed["matched_prototype"]
    print("type pack and indexed project: 7 checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(), args.fixtures.resolve()
    subprocess.run(["arch", "-x86_64", fixtures / "abi-x86_64"], check=True)
    subprocess.run([fixtures / "cpp-context"], check=True)
    both(zeus, fixtures / "abi-x86_64", verify_x86)
    both(zeus, fixtures / "abi-windows.exe", lambda call: verify_abi(call, True))
    search = fixtures / "loader/search-path"
    both(zeus, fixtures / "loader/windows-loader.exe",
         lambda call: verify_loader(call) + verify_loader(call, (search / "second",)))
    verify_loader_tls(zeus, fixtures / "loader")
    both(zeus, search / "app/windows-loader.exe", lambda call: verify_loader_search(call, search))
    both(zeus, fixtures / "elf-cleanup", verify_elf)
    both(zeus, fixtures / "cpp-context", verify_context)
    for level in (0, 2):
        tls = fixtures / f"loader/static-tls-O{level}"
        both(zeus, tls / "exe-only.exe", lambda call: verify_static_tls(call, False))
        both(zeus, tls / "with-dll.exe", lambda call: verify_static_tls(call, True))
        for kind in ("ud2", "chain"):
            both(zeus, fixtures / f"hardware/idiv-{kind}-O{level}.exe", lambda call: verify_fault(call, kind))
        both(zeus, fixtures / f"hardware/idiv-xmm-O{level}.exe", verify_xmm)
        both(zeus, fixtures / f"hardware/split-seh-O{level}.exe", verify_split_unwind)
        both(zeus, fixtures / f"copy/cpp-throwing-copy-O{level}.exe", verify_throwing_copy)
    verify_types(zeus, fixtures)
    if (fixtures / "hardware/windows-access.exe").exists():
        from verify_windows_access import verify_access, verify_dispatch
        both(zeus, fixtures / "hardware/windows-access.exe", verify_access)
        both(zeus, fixtures / "hardware/windows-dispatch.exe", verify_dispatch)


if __name__ == "__main__":
    main()
