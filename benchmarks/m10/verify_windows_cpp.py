"""Check Win64 C++ exception metadata and execution through the normal MCP tools."""

import argparse
from hashlib import sha256
from pathlib import Path
import re

from hoz_probe import mcp
from verify_semantics import both


def address(location):
    assert location["file_offset"] is not None, location
    return int(location["address"], 16)


def sites(call, function):
    offset = 0
    recovered = []
    while offset is not None:
        result = call("zeus_decompile_ssa", {
            "location": function,
            "exception_page": {"offset": offset, "limit": 64},
        })
        page = result["hir"]["exception_sites"]
        recovered.extend(page["items"])
        assert page["next_offset"] is None or page["next_offset"] > offset, page
        offset = page["next_offset"]
    return recovered


def link_map(path):
    symbols = {}
    for line in path.read_text().splitlines():
        words = line.split()
        if len(words) >= 3 and re.fullmatch(r"[\da-fA-F]{4}:[\da-fA-F]{8}", words[0]):
            try:
                symbols[words[1]] = int(words[2], 16)
            except ValueError:
                pass
    return symbols


def verify_fh3(call, symbols):
    checks = 0
    for function, types in (
        ("m10_cpp_catches", ["M10Fault", "int", None]),
        ("m10_cpp_nested", ["int", "M10Fault", None]),
        ("m10_cpp_cleanup_only", []),
    ):
        recovered = sites(call, function)
        catches = [site for site in recovered if site["mechanism"]["kind"] == "windows_cpp_catch"]
        cleanups = [site for site in recovered if site["mechanism"]["kind"] == "windows_cpp_cleanup"]
        handlers = {value for key, value in symbols.items() if function in key and key.startswith("?catch$")}
        destructors = {value for key, value in symbols.items() if function in key and key.startswith("?dtor$")}
        assert [site["catches"][0]["type_name"] for site in catches] == types, recovered
        assert {address(site["landing_pad"]) for site in catches} == handlers, recovered
        assert destructors and {address(site["landing_pad"]) for site in cleanups} == destructors, recovered
        assert all(site["catches"] == [] for site in cleanups), recovered
        assert all(site["mechanism"]["version"] == 3 for site in recovered), recovered
        assert all(address(site["table"]) == symbols[f"$cppxdata${function}"] for site in recovered), recovered
        assert all(symbols[function] <= address(site["start"]) < address(site["end"]) for site in recovered), recovered
        assert all(
            (site["catches"][0]["reference"] is None) == (expected_type is None)
            for site, expected_type in zip(catches, types, strict=True)
        ), recovered
        checks += 8
        if function == "m10_cpp_nested":
            inside, outside, _ = catches
            assert inside["mechanism"]["try_low"] > outside["mechanism"]["try_low"], catches
            assert inside["mechanism"]["try_high"] <= outside["mechanism"]["try_high"], catches
            assert inside["start"] == outside["start"] and inside["end"] == outside["end"], catches
            assert len({site["mechanism"]["state"] for site in cleanups}) >= 2, cleanups
            checks += 4
    return checks


def run(call, function, expected, registers=None, phases=None):
    result = call("zeus_emulate", {
        "location": function,
        "registers": registers or {},
        "exception_page": {"limit": 64},
        "write_page": {"limit": 64},
    })
    assert result["stop_reason"] == expected and result["unlifted_steps"] == 0, result
    page = result["exception_events"]
    assert page["next_offset"] is None and not result["exception_events_truncated"], result
    events = page["items"]
    assert all(event["code"] == "0xE06D7363" and event.get("thrown_type") for event in events), result
    if phases is not None:
        assert [event["phase"] for event in events] == phases.split(), result
    return result


def written_word(result, address):
    for item in result["written_ranges"]["items"]:
        offset = address - int(item["address"], 16)
        preview = bytes.fromhex(item["hex"])
        if 0 <= offset <= len(preview) - 4:
            return int.from_bytes(preview[offset:offset + 4], "little")
    raise AssertionError((hex(address), result))


def verify_fh3_runtime(call, symbols):
    entry = call("zeus_overview", {})["entry"]["address"]
    full = run(call, entry, {"Exited": 0})
    events = full["exception_events"]["items"]
    assert [e["thrown_type"] for e in events if e["phase"] == "catch"] == [
        "M10Fault", "int", "long", "M10Fault", "int", "long", "int",
    ], full
    assert written_word(full, symbols["destroyed"]) == 76, full
    assert all(address(e["target"]) for e in events if e["phase"] in ("catch", "cleanup", "resume")), full
    for function, value, expected, thrown in (
        ("m10_cpp_catches", 1, 15, "M10Fault"),
        ("m10_cpp_catches", 2, 20, "int"),
        ("m10_cpp_catches", 3, 101, "long"),
        ("m10_cpp_nested", 1, 43, "M10Fault"),
        ("m10_cpp_nested", 2, 37, "int"),
        ("m10_cpp_nested", 3, 102, "long"),
    ):
        report = run(call, function, {"Returned": expected}, {"rcx": value}, "raise cleanup catch resume")
        assert {e["thrown_type"] for e in report["exception_events"]["items"]} == {thrown}, report
    return 9


def verify_nested_runtime(call, symbols):
    entry = call("zeus_overview", {})["entry"]["address"]
    run(call, entry, {"Exited": 0})
    for function, registers, expected, phases, trace in (
        ("m10_cpp_rethrow", {"rcx": 0}, 0xFFFFFFFF, "", 15),
        ("m10_cpp_rethrow", {"rcx": 23}, 23, "raise cleanup catch rethrow cleanup cleanup catch resume", 123567),
        ("m10_cpp_replace", {}, 41, "raise catch raise cleanup catch resume", 274),
        ("m10_cpp_recaught", {}, 53, "raise catch rethrow catch resume resume", 1237),
        ("m10_cpp_copy_base", {}, 67, "raise catch resume", 1233),
        ("m10_cpp_virtual_ref", {}, 79, "raise catch resume", None),
        ("m10_cpp_pointer_base", {"rcx": 0}, 83, "raise catch resume", None),
        ("m10_cpp_pointer_base", {"rcx": 1}, 0xFFFFFFFF, "raise catch resume", None),
    ):
        result = run(call, function, {"Returned": expected}, registers, phases)
        if trace is not None:
            assert written_word(result, symbols["trace"]) == trace, result
    return 14


def verify_fh4_runtime(call, symbols):
    recovered = sites(call, "m10_fh4_case")
    catches = [site for site in recovered if site["mechanism"]["kind"] == "windows_cpp_catch"]
    [handler] = catches
    assert handler["catches"][0]["type_name"] == "int"
    assert address(handler["landing_pad"]) == symbols["m10_fh4_handler"]
    targets = handler["mechanism"]["continuations"]
    assert targets[0] is not None and targets[1] is not None and targets[0] != targets[1], targets
    cleanups = [site for site in recovered if site["mechanism"]["kind"] == "windows_cpp_cleanup"]
    assert {(site["mechanism"]["object_offset"], site["mechanism"]["indirect_object"]) for site in cleanups} == {
        (32, False), (48, True),
    }, cleanups
    run(call, call("zeus_overview", {})["entry"]["address"], {"Exited": 0})
    for value, expected, continuation in zip((6, 7), (106, 207), targets, strict=True):
        result = run(call, "m10_fh4_case", {"Returned": expected}, {"rcx": value},
                     "raise cleanup cleanup catch resume")
        events = result["exception_events"]["items"]
        assert [address(e["target"]) for e in events if e["phase"] == "cleanup"] == [symbols["m10_fh4_cleanup"]] * 2
        assert address(events[-1]["target"]) == continuation, result
        assert written_word(result, symbols["m10_fh4_trace"]) == 21, result
    return 11


def verify_split_cpp(call, symbols, version, digest):
    def symbol(name):
        return symbols[f"m10_cpp_split_{name}"]

    def decompile(name):
        result = call("zeus_decompile_ssa", {
            "location": hex(symbol(name)),
            "exception_page": {"limit": 16},
            "hir_page": {"limit": 64},
        })
        assert int(result["address"], 16) == symbol(name), result
        assert result["artifact"]["sha256"] == digest, result
        return result["hir"]

    primary = decompile("case")
    bridge = decompile("bridge")
    assert all(not hir.get("exception_sites", {}).get("items") for hir in (primary, bridge))
    [guard] = [item["node"] for item in primary["statements"]["items"]
               if item["node"]["kind"] == "conditional_jump"]
    assert guard["test"]["text"] == "arg0 != 0", guard
    assert guard["jump"] == {"kind": "address", "target": symbol("bridge")}, guard
    [transfer] = [item["node"] for item in bridge["statements"]["items"]]
    assert transfer == {"kind": "jump", "jump": {"kind": "address", "target": symbol("cold")}}, transfer
    hir = decompile("cold")
    page = hir["exception_sites"]
    assert page["next_offset"] is None, page
    catch, inner, outer = page["items"]
    assert all(address(site["start"]) == symbol("call") + 1
               and address(site["end"]) == symbol("cold_resume")
               and address(site["table"]) == symbol("info")
               and site["mechanism"]["version"] == version for site in page["items"]), page
    assert catch["mechanism"]["kind"] == "windows_cpp_catch", catch
    assert address(catch["landing_pad"]) == symbol("catch"), catch
    [descriptor] = catch["catches"]
    assert descriptor["type_name"] == "M10SplitFault" and descriptor["reference"], catch
    assert catch["mechanism"]["object_offset"] == 56, catch
    assert [
        (site["mechanism"]["state"], site["mechanism"]["next_state"], address(site["landing_pad"]))
        for site in (inner, outer)
    ] == [(2, 1, symbol("inner")), (1, 0, symbol("outer"))], page

    nodes = [item["node"] for item in hir["statements"]["items"]]
    assert any(node["kind"] == "region" and node["header"]["kind"] == "windows_cpp_try"
               for node in nodes), nodes
    [funclet] = [node for node in nodes if node["kind"] == "windows_cpp_funclet"]
    assert funclet["continuation"] == {
        "kind": "from_funclet" if version == 3 else "from_metadata",
        "targets": [symbol("hot_resume"), symbol("cold_resume")],
    }, funclet
    for name in ("inner", "outer", "catch"):
        assert decompile(name)["statements"]["items"]

    unwind_phases = "raise cleanup cleanup catch resume"
    run(call, hex(symbol("entry")), {"Exited": 0}, phases=f"{unwind_phases} {unwind_phases}")
    for value, expected, resume in ((0, 11, None), (6, 106, "hot_resume"), (7, 207, "cold_resume")):
        result = run(call, hex(symbol("case")), {"Returned": expected}, {"rcx": value},
                     unwind_phases if resume else "")
        assert result["artifact"]["sha256"] == digest, result
        assert written_word(result, symbol("trace")) == (213 if resume else 0), result
        if resume:
            events = result["exception_events"]["items"]
            assert [address(event["target"]) for event in events[1:]] == [
                symbol("inner"), symbol("outer"), symbol("catch"), symbol(resume),
            ], events
            assert all(address(event["location"]) == symbol("call") + 5 for event in events[1:4]), events
            assert {event["thrown_type"] for event in events} == {"M10SplitFault"}, events
    return 21


def verify_onnx_fh4(zeus, binary):
    # Microsoft.ML.OnnxRuntime 1.20.1, runtimes/win-x64/native/onnxruntime.dll.
    assert sha256(binary.read_bytes()).hexdigest() == "4cb41e89b8bf30578e1dd95e9c40292d61974a4bfcd666409302c4f0c5aa8ce0"
    with mcp([zeus, "--mcp", binary]) as (call, _):
        catches = sites(call, "0x180011e70")
        assert [site["catches"][0]["type_name"] for site in catches] == [
            "onnxruntime::NotImplementedException", "std::exception", None,
        ], catches
        assert [address(site["landing_pad"]) for site in catches] == [0x1808e5c30, 0x1808e5c70, 0x1808e5cb0], catches
        assert all(address(site["table"]) == 0x1809f9228 for site in catches), catches
        assert all(address(site["start"]) == 0x180011e74 and address(site["end"]) == 0x180011ea3 for site in catches), catches
        assert [site["mechanism"]["continuations"] for site in catches] == [
            [0x180011ea3, None], [0x180011ead, None], [0x180011ea3, None],
        ], catches
        assert all(site["mechanism"]["kind"] == "windows_cpp_catch" and site["mechanism"]["version"] == 4 for site in catches), catches
        cleanups = sites(call, "0x180001cd0")
        assert len(cleanups) > 64 and all(site["mechanism"]["kind"] == "windows_cpp_cleanup" for site in cleanups), cleanups
        assert address(cleanups[0]["landing_pad"]) == 0x1800067e0 and cleanups[0]["mechanism"]["object_offset"] == 184, cleanups
    print(f"{binary.name} direct: 8 checks passed")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--onnx-fh4", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(), args.fixtures.resolve()
    for level in (0, 2):
        base = fixtures / f"cpp-eh3-O{level}"
        symbols = link_map(base.with_suffix(".map"))
        both(zeus, base.with_suffix(".exe"), lambda call: verify_fh3(call, symbols) + verify_fh3_runtime(call, symbols))
        base = fixtures / f"cpp-nested-O{level}"
        symbols = link_map(base.with_suffix(".map"))
        both(zeus, base.with_suffix(".exe"), lambda call: verify_nested_runtime(call, symbols))
        for version in (3, 4):
            base = fixtures / f"cpp-split-fh{version}-O{level}"
            binary = base.with_suffix(".exe")
            symbols = link_map(base.with_suffix(".map"))
            digest = sha256(binary.read_bytes()).hexdigest()
            both(zeus, binary, lambda call: verify_split_cpp(call, symbols, version, digest))
    base = fixtures / "cpp-fh4"
    symbols = link_map(base.with_suffix(".map"))
    both(zeus, base.with_suffix(".exe"), lambda call: verify_fh4_runtime(call, symbols))
    if args.onnx_fh4:
        verify_onnx_fh4(zeus, args.onnx_fh4.resolve())


if __name__ == "__main__":
    main()
