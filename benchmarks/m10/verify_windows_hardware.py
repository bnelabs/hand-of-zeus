"""Compare HoZ Win64 divide traps and edited-context continuation with native values."""

import argparse
import json
from pathlib import Path

from verify_semantics import both
from verify_windows_cpp import link_map


def run(call, location, registers=None):
    result = call("zeus_emulate", {
        "location": location,
        "registers": registers or {},
        "exception_page": {"limit": 16},
    })
    assert result["unlifted_steps"] == 0, result
    assert result["exception_events"]["next_offset"] is None and not result["exception_events_truncated"], result
    return result, result["exception_events"]["items"]


def verify_resume(call, fault_pc, results):
    entry = call("zeus_overview", {})["entry"]["address"]
    full, events = run(call, entry)
    assert full["stop_reason"] == {"Exited": 0}, full
    assert [(event["phase"], event["code"]) for event in events] == [
        (phase, code) for code in ("0xC0000094", "0xC0000095")
        for phase in ("raise", "filter", "continue")
    ], events
    assert all(event["location"]["address"] == fault_pc for event in events if event["phase"] != "filter"), events
    assert [event["disposition"] for event in events if event["phase"] == "filter"] == [-1, -1], events
    results.append(full)
    for numerator, divisor, value, expected_code in (
        (-85, 5, -17, None),
        (-85, 0, -21, "0xC0000094"),
        (-(1 << 63), -1, -(1 << 62), "0xC0000095"),
    ):
        registers = {"rcx": numerator % (1 << 64), "rdx": divisor % (1 << 64)}
        result, events = run(call, "m10_idiv_resume", registers)
        assert result["stop_reason"] == {"Returned": value % (1 << 64)}, result
        if expected_code is None:
            assert not events, events
        else:
            assert [event["phase"] for event in events] == ["raise", "filter", "continue"], events
            assert all(event["code"] == expected_code for event in events), events
        results.append(result)
    return 4


def verify_unhandled(call, fault_pc, results):
    result, events = run(call, "m10_idiv_uncaught_overflow")
    assert result["stop_reason"] == {
        "UnhandledWindowsException": {"code": 0xC0000095, "address": int(fault_pc, 16)},
    }, result
    assert [(event["phase"], event["location"]["address"]) for event in events] == [("raise", fault_pc)], events
    results.append(result)
    return 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(), args.fixtures.resolve()
    results = []
    for level in (0, 2):
        for kind, verify in (("resume", verify_resume), ("uncaught", verify_unhandled)):
            path = fixtures / f"idiv-{kind}-O{level}"
            fault_pc = f"0x{link_map(path.with_suffix('.map'))['m10_idiv_fault_ip']:X}"
            both(zeus, path.with_suffix(".exe"), lambda call: verify(call, fault_pc, results))
    if args.output:
        args.output.write_text(json.dumps(results, indent=2) + "\n")


if __name__ == "__main__":
    main()
