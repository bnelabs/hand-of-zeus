"""Compare HoZ Win64 access-violation and multi-mechanism exception dispatch with Windows."""

import argparse
from pathlib import Path

from verify_native_quality import decompile, lines
from verify_semantics import both


def emulate(call, location, registers=None):
    items = []
    offset = 0
    while True:
        result = call("zeus_emulate", {
            "location": location,
            "registers": registers or {},
            "exception_page": {"offset": offset, "limit": 64},
        })
        assert result["unlifted_steps"] == 0, result
        assert not result["exception_events_truncated"], result
        page = result["exception_events"]
        items.extend(page["items"])
        if page["next_offset"] is None:
            return result, items
        offset = page["next_offset"]


def verify_access(call):
    entry = call("zeus_overview", {})["entry"]["address"]
    full, _ = emulate(call, entry)
    assert full["stop_reason"] == {"Exited": 0}, full

    cases = [
        (0, 0, 76, []),
        (1, 0x1000, 76, ["raise", "filter", "continue"]),
        (1, 0x4000000120, 76, ["raise", "filter", "continue"]),
        (2, 0, 183, ["raise", "filter", "continue"]),
        (3, 0, 47, ["raise", "filter", "continue"]),
        (3, 0x4000000680, 47, ["raise", "filter", "continue"]),
        (4, 0, 24, ["raise", "filter", "continue"]),
        (4, 0x2690000290, 24, ["raise", "filter", "continue"]),
        (5, 0, 91, ["raise", "filter", "continue"]),
        (6, 0x17000, 1423, ["raise", "filter", "filter", "cleanup", "catch"]),
        (7, 0, 137, ["raise", "filter", "continue"]),
        (7, 0x46a0000630, 137, ["raise", "filter", "continue"]),
        (8, 0, 137, []),
    ]
    for mode, address, expected, phases in cases:
        result, events = emulate(call, "m10_av_case", {"rcx": mode, "rdx": address})
        assert result["stop_reason"] == {"Returned": expected}, (mode, hex(address), result)
        assert [event["phase"] for event in events] == phases, (mode, hex(address), events)
        if phases:
            assert all(event["code"] == "0xC0000005" for event in events), events

    static = decompile(call, "m10_av_case")
    assert lines(static), static
    return len(cases) + 2


def verify_dispatch(call):
    entry = call("zeus_overview", {})["entry"]["address"]
    full, _ = emulate(call, entry)
    assert full["stop_reason"] == {"Exited": 0}, full

    cases = [
        (
            0,
            4755,
            ["raise", "vectored", "vectored", "filter", "continue_handler", "continue", "raise", "vectored", "continue"],
            ["0x80000003"] * 9,
        ),
        (
            1,
            217300,
            ["raise", "filter", "continue", "raise", "filter", "cleanup", "catch"],
            ["0xC000001D"] * 7,
        ),
        (
            2,
            31123,
            ["raise", "filter", "continue", "raise", "filter", "continue", "raise", "filter", "continue"],
            ["0x80000003"] * 3 + ["0x80000004"] * 6,
        ),
        (3, 444, ["raise", "filter", "continue"], ["0xC0000005"] * 3),
        (4, 155, ["raise", "filter", "continue"], ["0xC0000005"] * 3),
        (5, 666, ["raise", "raise", "filter", "catch", "filter", "catch"], ["0xC0000005"] * 6),
        (6, 888, ["raise", "filter", "catch"], ["0xE1230077"] * 3),
        (
            7,
            3785,
            ["raise", "vectored", "continue", "raise", "vectored", "continue"],
            ["0xC0000005"] * 3 + ["0x80000001"] * 3,
        ),
        (
            8,
            122123,
            ["raise", "vectored", "continue"] * 3,
            ["0x80000003"] * 3 + ["0x80000004"] * 6,
        ),
        (9, 100434, ["raise", "filter", "cleanup", "catch"], ["0xC0000005"] * 4),
        (10, 999, ["raise", "filter", "catch"], ["0xE1230099"] * 3),
        (11, 777, ["raise", "filter", "continue"], ["0x80000003"] * 3),
    ]
    int3_addr = None
    custom_pers_addr = None
    unwind_pers_addr = None
    for mode, expected, phases, codes in cases:
        result, events = emulate(call, "m10_dispatch_case", {"rcx": mode})
        assert result["stop_reason"] == {"Returned": expected}, (mode, result)
        assert [event["phase"] for event in events] == phases, (mode, events)
        assert [event["code"] for event in events] == codes, (mode, events)
        if mode == 0:
            int3_addr = events[0]["location"]["address"]
        elif mode == 1:
            custom_pers_addr = events[1]["target"]["address"]
        elif mode == 9:
            unwind_pers_addr = events[1]["target"]["address"]

    noncont, events = emulate(call, "m10_disp_noncontinuable")
    assert noncont["stop_reason"]["UnhandledWindowsException"]["code"] == 0xC0000025, noncont
    assert [event["phase"] for event in events] == ["raise", "filter"], events

    for fn in ("m10_dispatch_case", "m10_disp_noncontinuable", custom_pers_addr, unwind_pers_addr):
        body = decompile(call, fn)
        assert lines(body), (fn, body)
    int3_body = decompile(call, int3_addr)
    assert lines(int3_body) and "__debugbreak();" in lines(int3_body), int3_body
    return len(cases) + 7


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(strict=True), args.fixtures.resolve()
    both(zeus, fixtures / "windows-access.exe", verify_access)
    both(zeus, fixtures / "windows-dispatch.exe", verify_dispatch)


if __name__ == "__main__":
    main()
