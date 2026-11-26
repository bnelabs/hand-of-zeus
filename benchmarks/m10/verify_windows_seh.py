"""Check structured C SEH and modeled dispatch on compiler-generated Win64 PE files."""

import argparse
from pathlib import Path

from verify_native_quality import decompile, lines
from verify_semantics import OUT, both


CODE = 0xE1230007
NEGATIVE = 0xFFFFFFFF


def verify_static(call):
    for name, catches in (
        ("m10_seh", 1),
        ("m10_seh_filter", 1),
        ("m10_seh_two_calls", 1),
        ("m10_seh_separate", 2),
    ):
        result = decompile(call, name)
        body = lines(result)
        assert body.count("__try {") == body.count("__except (") == catches, result
        assert "goto " not in body, result
        scopes = result["hir"]["exception_sites"]["items"]
        assert len(scopes) == catches and all(
            scope["mechanism"]["kind"] == "windows_except" for scope in scopes
        ), scopes
    result = decompile(call, "m10_seh_finally")
    body = lines(result)
    [scope] = result["hir"]["exception_sites"]["items"]
    assert scope["mechanism"]["kind"] == "windows_finally", scope
    assert body.count("__try {") == body.count("__finally {") == 1, result
    assert "goto " not in body, result
    [cleanup] = [
        row["node"]["header"] for row in result["hir"]["statements"]["items"]
        if row["node"]["kind"] == "region" and row["node"]["header"]["kind"] == "windows_finally"
    ]
    assert cleanup["landing_pad"] == int(scope["landing_pad"]["address"], 16), cleanup
    nested = decompile(call, "m10_seh_nested")["hir"]["exception_sites"]["items"]
    assert {item["mechanism"]["kind"] for item in nested} == {"windows_except", "windows_finally"}, nested
    return 6


def verify_execution(call):
    def execute(name, arguments, stop, phases=(), *, write=None, disposition=None, code=CODE):
        result = call(
            "zeus_emulate", {
                "location": name,
                "registers": arguments,
                "memory": [{"address": hex(OUT), "hex": "00000000"}],
                "write_page": {"limit": 24},
                "exception_page": {"limit": 64},
            },
        )
        assert result["unlifted_steps"] == 0, result
        if isinstance(stop, int):
            assert result["stop_reason"] == {"Returned": stop}, result
        else:
            kind, value = stop
            actual = result["stop_reason"].get(kind)
            if kind == "UnhandledWindowsException":
                actual = actual and actual["code"]
            assert actual == value, result
        assert not result["exception_events_truncated"], result
        events = result["exception_events"]["items"]
        assert tuple(event["phase"] for event in events) == phases, result
        if code is not None:
            assert all(int(event["code"], 16) == code for event in events), events
        if disposition is not None:
            assert [event["disposition"] for event in events if event["phase"] == "filter"] == [disposition], events
        if write is not None:
            [data] = [
                item for item in result["written_ranges"]["items"] if int(item["address"], 16) == OUT
            ]
            assert data["hex"] == write.to_bytes(4, "little").hex() and data["length"] == 4, data
        return events

    execute("m10_seh", {"rcx": NEGATIVE}, 78, ("raise", "catch"))
    execute("m10_seh_filter", {"rcx": NEGATIVE}, 93, ("raise", "filter", "catch"), disposition=1)
    execute("m10_seh_finally", {"rcx": 5, "rdx": OUT}, 15, write=1)
    execute("m10_seh_separate", {"rcx": NEGATIVE, "rdx": NEGATIVE}, 150,
            ("raise", "catch", "raise", "catch"))
    execute("m10_seh_two_calls", {"rcx": NEGATIVE, "rdx": 1}, 98, ("raise", "catch"))
    execute("m10_seh_two_calls", {"rcx": 1, "rdx": NEGATIVE}, 98, ("raise", "catch"))
    execute("m10_seh_two_calls", {"rcx": 1, "rdx": 2}, 10)
    execute("m10_seh_nested", {"rcx": NEGATIVE, "rdx": OUT}, 42,
            ("raise", "filter", "cleanup", "catch"), write=123, disposition=1)
    execute("m10_seh_nested", {"rcx": 1, "rdx": OUT}, 3, write=2)
    execute("m10_seh_continue", {"rcx": NEGATIVE}, 0xFFFFFFFD,
            ("raise", "filter", "continue"), disposition=-1)
    execute("m10_seh_reject", {"rcx": NEGATIVE}, ("UnhandledWindowsException", CODE),
            ("raise", "filter"), disposition=0)
    execute("m10_seh_parameters", {"rcx": 0}, 9, ("raise", "filter", "catch"),
            disposition=1, code=0xE123000A)
    execute("m10_seh_parameters", {"rcx": 1}, ("UnhandledWindowsException", 0xC0000025),
            ("raise", "filter"), disposition=-1, code=0xE123000A)
    entry = call("zeus_overview", {})["entry"]["address"]
    events = execute(entry, {}, ("Exited", 0), (
        "raise", "catch", "raise", "filter", "catch", "raise", "cleanup", "catch",
        "raise", "catch", "raise", "catch", "raise", "catch", "raise", "catch",
        "raise", "filter", "cleanup", "catch", "raise", "filter", "continue",
        "raise", "filter", "catch",
    ), code=None)
    assert len({event["depth"] for event in events}) >= 3, events
    return 14


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    for level in (0, 2):
        both(
            args.zeus.resolve(strict=True),
            args.fixtures / f"seh-O{level}.exe",
            lambda call: verify_static(call) + verify_execution(call),
        )


if __name__ == "__main__":
    main()
