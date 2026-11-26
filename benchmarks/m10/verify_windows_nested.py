"""Verify nested Win64 SEH and C++ regions on files and reopened indexes."""

import argparse
from pathlib import Path
import re

from verify_native_quality import decompile, lines
from verify_semantics import both


def regions(result):
    rows = result["hir"]["statements"]
    assert rows["next_offset"] is None, rows
    return [row for row in rows["items"] if row["node"]["kind"] == "region"]


def verify_nested_finally(call):
    result = decompile(call, "m10_seh_nested")
    outer, inner, cleanup, handler = regions(result)
    assert [row["node"]["header"]["kind"] for row in (outer, inner, cleanup, handler)] == [
        "windows_try", "windows_try", "windows_finally", "windows_except",
    ], result
    assert [row["parent"] for row in (outer, inner, cleanup, handler)] == [None, outer["id"], outer["id"], None], result
    assert all(row["location"]["file_offset"] is not None for row in (outer, inner, cleanup, handler)), result
    body = lines(result)
    assert "goto " not in body and "abnormal_termination(), 0, 0)" not in body, result
    body_of_cleanup = [row["node"]["instruction"]["op"] for row in result["hir"]["statements"]["items"]
                       if row["parent"] == cleanup["id"] and row["node"]["kind"] == "instruction"]
    assert body_of_cleanup == ["Call"], result
    return 5


def verify_nested_filters(call):
    name = "m10_seh_nested_catches"
    result = decompile(call, name)
    outer, inner, filtered, unfiltered = regions(result)
    headers = [row["node"]["header"] for row in (outer, inner, filtered, unfiltered)]
    assert [header["kind"] for header in headers] == ["windows_try", "windows_try", "windows_except", "windows_except"], result
    assert [row["parent"] for row in (outer, inner, filtered, unfiltered)] == [None, outer["id"], outer["id"], None], result
    assert headers[2]["filter"] and headers[3]["filter"] is None and "goto " not in lines(result), result
    for value, expected, disposition, landing in (
        (3, 31, None, None), (1, 78, 1, headers[2]["landing_pad"]), (2, 89, 0, headers[3]["landing_pad"]),
    ):
        run = call("zeus_emulate", {"location": name, "registers": {"rcx": value}, "exception_page": {"limit": 32}})
        assert run["stop_reason"] == {"Returned": expected} and run["unlifted_steps"] == 0, run
        events = run["exception_events"]["items"]
        if disposition is None:
            assert not events, run
        else:
            assert [event["phase"] for event in events] == ["raise", "filter", "catch"], run
            assert events[1]["disposition"] == disposition, run
            assert int(events[2]["target"]["address"], 16) == landing, run
    entry = call("zeus_overview", {})["entry"]["address"]
    complete = call("zeus_emulate", {"location": entry})
    assert complete["stop_reason"] == {"Exited": 0} and complete["unlifted_steps"] == 0, complete
    return 7


def cpp_funclets(result):
    return [row for row in result["hir"]["statements"]["items"] if row["node"]["kind"] == "windows_cpp_funclet"]


def verify_cpp_tree(call):
    result = decompile(call, "m10_cpp_nested")
    outer, inner, integer, reference, catch_all = regions(result)
    headers = [row["node"]["header"] for row in (outer, inner, integer, reference, catch_all)]
    assert [header["kind"] for header in headers] == ["windows_cpp_try"] * 2 + ["windows_cpp_catch"] * 3, result
    assert [row["parent"] for row in (outer, inner, integer, reference, catch_all)] == [None, outer["id"], outer["id"], None, None], result
    assert [header["type_name"] for header in headers[2:]] == ["int", "M10Fault", None], result
    assert headers[1]["try_low"] > headers[0]["try_low"] and headers[1]["catch_high"] <= headers[0]["try_high"], result
    assert headers[1]["protected_ranges"] == headers[0]["protected_ranges"], result
    scopes = result["hir"]["exception_sites"]["items"]
    catches = [site for site in scopes if site["mechanism"]["kind"] == "windows_cpp_catch"]
    cleanups = [site for site in scopes if site["mechanism"]["kind"] == "windows_cpp_cleanup"]
    assert [header["landing_pad"] for header in headers[2:]] == [int(site["landing_pad"]["address"], 16) for site in catches], result
    unwind = [row["node"] for row in result["hir"]["statements"]["items"] if row["node"]["kind"] == "windows_cpp_cleanup"]
    assert [(node["target"], node["state"], node["next_state"]) for node in unwind] == [
        (int(site["landing_pad"]["address"], 16), site["mechanism"]["state"], site["mechanism"]["next_state"])
        for site in cleanups
    ], result
    for row, catch in zip(cpp_funclets(result), (integer, reference, catch_all), strict=True):
        node = row["node"]
        assert row["parent"] == catch["id"] and row["location"] == catch["location"], result
        assert node["continuation"]["kind"] == "from_funclet", result
        body = call("zeus_decompile_ssa", {"location": hex(node["target"])})
        expected = [int(value, 16) for value in re.findall(r"return (0x[\da-fA-F]+);", lines(body))]
        assert node["continuation"]["targets"] == expected and expected, body
    return 10


def verify_cpp_recaught(call):
    outer = decompile(call, "m10_cpp_recaught")
    [dispatch] = cpp_funclets(outer)
    middle = decompile(call, hex(dispatch["node"]["target"]))
    inner, catch = [row for row in regions(middle) if row["node"]["header"]["kind"].startswith("windows_cpp_")]
    assert inner["node"]["header"]["kind"] == "windows_cpp_try", middle
    assert catch["node"]["header"]["kind"] == "windows_cpp_catch", middle
    assert catch["node"]["header"]["type_name"] == "Failure", middle
    [dispatch] = cpp_funclets(middle)
    assert dispatch["parent"] == catch["id"] and dispatch["node"]["continuation"]["kind"] == "from_funclet", middle
    return 4


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(strict=True), args.fixtures.resolve()
    for level in (0, 2):
        both(zeus, fixtures / f"seh-O{level}.exe", verify_nested_finally)
        both(zeus, fixtures / f"seh-nested-O{level}.exe", verify_nested_filters)
        both(zeus, fixtures / f"cpp-eh3-O{level}.exe", verify_cpp_tree)
        both(zeus, fixtures / f"cpp-nested-O{level}.exe", verify_cpp_recaught)


if __name__ == "__main__":
    main()
