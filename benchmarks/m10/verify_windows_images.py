"""Verify relocated Win64 C++ exceptions and exception_ptr through the HoZ MCP API."""

import argparse
from hashlib import sha256
import json
from pathlib import Path

from verify_semantics import both
from verify_windows_cpp import link_map, written_word


def run(call, entry, expected, dll=None):
    arguments = {
        "location": entry,
        "exception_page": {"limit": 64},
        "write_page": {"limit": 64},
    }
    if dll is not None:
        arguments["modules"] = [str(dll)]
    result = call("zeus_emulate", arguments)
    assert result["stop_reason"] == expected, (entry, result["stop_reason"], result["final_pc"])
    assert result["unlifted_steps"] == 0, result
    events = result["exception_events"]
    assert events["next_offset"] is None and not result["exception_events_truncated"], result
    assert all(event["code"] == "0xE06D7363" and event.get("thrown_type") for event in events["items"]), result
    if dll is not None:
        module, = result["modules"]
        assert module["name"] == dll.name and module["sha256"] == sha256(dll.read_bytes()).hexdigest(), module
        assert module["preferred_base"] == "0x140000000" and module["loaded_base"] != module["preferred_base"], module
        for event in events["items"]:
            for location in (event["location"], event["target"]):
                if location is not None:
                    assert location["file_offset"] is not None, location
                    if location.get("module") == dll.name:
                        assert int(location["address"], 16) == (
                            int(module["loaded_base"], 16) + int(location["rva"], 16)
                        ), location
    return result


def verify_images(call, symbols, dll, results):
    entry = call("zeus_overview", {})["entry"]["address"]
    full = run(call, entry, {"Exited": 0}, dll)
    forward = run(call, "m10_images_forward", {"Returned": 42}, dll)
    reverse = run(call, "m10_images_reverse", {"Returned": 82}, dll)
    assert written_word(full, symbols["trace"]) == 56749, full
    assert written_word(forward, symbols["trace"]) == 1234, forward
    assert written_word(reverse, symbols["trace"]) == 56749, reverse
    events = full["exception_events"]["items"]
    assert all(event["thrown_type"] == "M10ImageFault" for event in events), events
    raises = [event["location"].get("module") for event in events if event["phase"] == "raise"]
    catches = [event["target"].get("module") for event in events if event["phase"] == "catch"]
    assert raises == [dll.name, None] and catches == [None, dll.name], events
    assert [event["phase"] for event in events] == ["raise", "cleanup", "catch", "resume"] * 2, events
    results.extend([full, forward, reverse])
    return 3


def verify_pointer(call, symbols, results):
    entry = call("zeus_overview", {})["entry"]["address"]
    result = run(call, entry, {"Exited": 0})
    assert written_word(result, symbols["trace"]) == 12143, result
    events = result["exception_events"]["items"]
    assert [event["phase"] for event in events] == ["raise", "catch", "resume", "rethrow", "catch", "resume"], events
    assert all(event["thrown_type"] == "M10HeldFault" for event in events), events
    results.append(result)
    return 1


def verify_compound(call, symbols, dll, results):
    entry = call("zeus_overview", {})["entry"]["address"]
    result = run(call, entry, {"Exited": 0}, dll)
    assert written_word(result, symbols["trace"]) == 1234544, result
    events = result["exception_events"]["items"]
    assert [event["phase"] for event in events] == [
        "raise", "cleanup", "catch", "resume", "rethrow", "catch", "resume",
    ], events
    assert events[0]["location"]["module"] == dll.name and events[1]["target"]["module"] == dll.name, events
    assert all(event["thrown_type"] == "M10ImageFault" for event in events), events
    results.append(result)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--compound", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(), args.fixtures.resolve()
    results = []
    for level in (0, 2):
        dll = fixtures / f"m10-images-O{level}.dll"
        images = fixtures / f"cpp-images-O{level}"
        symbols = link_map(images.with_suffix(".map"))
        both(zeus, images.with_suffix(".exe"), lambda call: verify_images(call, symbols, dll, results))
        pointer = fixtures / f"cpp-exception-ptr-O{level}"
        symbols = link_map(pointer.with_suffix(".map"))
        both(zeus, pointer.with_suffix(".exe"), lambda call: verify_pointer(call, symbols, results))
        if args.compound:
            compound = args.compound.resolve() / f"cpp-images-exception-ptr-O{level}"
            symbols = link_map(compound.with_suffix(".map"))
            both(zeus, compound.with_suffix(".exe"), lambda call: verify_compound(call, symbols, dll, results))
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
