"""Check aggregate, return and Windows SEH evidence on files and reopened indexes."""

import argparse
from pathlib import Path
import struct

from verify_semantics import OUT, both, run


def decompile(call, name):
    return call("zeus_decompile_ssa", {
        "location": name, "hir_page": {"limit": 64}, "exception_page": {"limit": 32},
    })


def lines(result):
    return "\n".join(line["text"] for line in result["lines"])


def native_quality(call, prefix, arm, debug):
    def recover(name):
        return decompile(call, prefix + "m10_" + name)

    layout = recover("aggregate")
    cell_result, overlap_result = recover("cell"), recover("overlap")
    cell = int(cell_result["address"], 16)
    overlap = int(overlap_result["address"], 16)
    entry = int(layout["address"], 16)
    [observed] = layout["hir"]["aggregate_layouts"]
    assert observed["minimum_observed_size"] == 40, observed
    assert [(item["offset"], item["bytes"], item["stride"], item["overlaps"],
             {site["function"] for site in item["accesses"]}) for item in observed["fields"]] == [
        (0, 1, None, False, {entry}), (4, 4, None, False, {cell}),
        (8, 2, None, False, {cell}), (12, 4, 4, False, {entry}),
        (32, 2, None, True, {overlap}), (32, 8, None, True, {overlap}),
    ], observed
    assert all(not site["write"] for f in observed["fields"] for site in f["accesses"])
    pair = recover("aggregate_pair")
    left, right = pair["hir"]["aggregate_layouts"]
    assert [(item["offset"], item["bytes"]) for item in left["fields"]] == [(0, 4), (4, 2), (8, 4)], left
    assert [(item["offset"], item["bytes"]) for item in right["fields"]] == [(0, 4), (4, 2), (12, 4)], right
    void, identity = recover("void_store"), recover("identity_store")
    if debug:
        params = layout["hir"]["parameters"]
        assert [(param["name"], param["ty"]["value"]) for param in params] == [
            ("reading", {"Pointer": {"Named": "Reading"}}), ("index", {"Int": {"bits": 32, "signed": False}}),
        ], params
        assert [item["field_name"] for item in observed["fields"]] == [
            "status", "cell.count", "cell.weight", "samples", "token.low", "token.packed",
        ], observed
        assert observed["fields"][3]["declared_array_length"] == 4, observed
        assert all(text in lines(layout) for text in
                   ("reading->samples[", "m10_cell(&reading->cell)", "m10_overlap(&reading->token)")), layout
        assert "token->low" in lines(overlap_result) and "token->packed" in lines(overlap_result), overlap_result
        assert "m10_cell(&a->cell)" in lines(pair) and "m10_cell(&b->cell)" in lines(pair), pair
        assert void["hir"]["return_type"] == {"kind": "concrete", "value": "Void"}, void
        assert void["hir"]["return_evidence"] == {"kind": "debug_void"}, void
        assert "return;" in lines(void), void
        tail = recover("void_tail")
        assert tail["hir"]["return_evidence"] == {"kind": "void_tail_call"}, tail
        assert tail["hir"]["return_type"] == void["hir"]["return_type"], tail
        batch = call("zeus_decompile_ssa_batch", {
            "locations": [layout["address"], "m10_missing", "m10_identity_store", layout["address"]],
        })
        first, unknown, stored, repeated = batch["items"]
        assert first == repeated and first["lines"] == layout["lines"], batch
        assert unknown["location"] == "m10_missing" and unknown["error"], batch
        assert stored["lines"] == identity["lines"], stored
        call("zeus_types", {"action": "load", "header": "void m10_identity_store(uint64_t *out, uint64_t value);"})
        edited = recover("identity_store")
        assert edited["hir"]["return_type"] == {"kind": "concrete", "value": "Void"}, edited
        assert edited["hir"]["return_evidence"] == {"kind": "declared"}, edited
        assert "return;" in lines(edited), edited
        [edited_batch] = call("zeus_decompile_ssa_batch", {"locations": [identity["address"]]})["items"]
        assert edited["lines"] == edited_batch["lines"], edited_batch
    else:
        evidence = void["hir"]["return_evidence"]
        assert evidence["kind"] == "caller_discard" and evidence["call_sites"], evidence
        assert void["hir"]["return_type"] == {"kind": "unknown"}, void
        assert "return;" in lines(void) and "recovered direct callers" in lines(void), void
    if arm:
        evidence = identity["hir"]["return_evidence"]
        assert evidence["kind"] == "caller_use" and evidence["register"] == "x0", evidence
        assert len(evidence["call_sites"]) == 1, evidence
    pointee = {"Int": {"bits": 64, "signed": False}} if debug else "Void"
    assert identity["hir"]["return_type"]["value"] == {"Pointer": pointee}, identity
    if prefix:
        gp0, gp1 = ("x0", "x1") if arm else ("rdi", "rsi")
        ordinary = struct.pack("<B3xIHHIIII4xQ", 3, 12, 5, 0, 11, 23, 37, 59,
                               (0xABC << 32) | 0x1234)
        wide = struct.pack("<B3xIHHIIII4xQ", 255, 0xfffffffc, 1, 0, 0xffffffff, 0, 0, 0,
                           0x100000001)
        for blob, index, expected in (
            (ordinary, 6, 3 + 12 + 5 + 37 + 0xABC + 0x1234),
            (ordinary, 11, 3 + 12 + 5 + 59 + 0xABC + 0x1234),
            (wide, 0, 0xfffffffd + 0xffffffff + 255 + 2),
        ):
            run(call, prefix + "m10_aggregate", {gp0: OUT, gp1: index},
                memory=[(OUT, blob)], expected=expected)
    return 6 + (18 if debug else 2) + (2 if arm else 0) + bool(prefix) * 3


def seh(call):
    for name, filtered, value, expected in (
        ("m10_seh", False, 3, 10), ("m10_seh_filter", True, 4, 14),
    ):
        result = decompile(call, name)
        [site] = result["hir"]["exception_sites"]["items"]
        assert site["mechanism"]["kind"] == "windows_except", result
        assert bool(site["mechanism"]["filter"]) == filtered, site
        assert int(site["start"]["address"], 16) < int(site["end"]["address"], 16), site
        assert site["landing_pad"]["file_offset"] is not None, site
        assert "__try {" in lines(result) and "__except (" in lines(result), result
        assert "goto " not in lines(result), result
        run(call, name, {"rcx": value}, expected=expected)
    result = decompile(call, "m10_seh_finally")
    [cleanup] = result["hir"]["exception_sites"]["items"]
    assert cleanup["mechanism"]["kind"] == "windows_finally", cleanup
    assert int(cleanup["landing_pad"]["address"], 16) > int(result["address"], 16), cleanup
    executed = run(call, "m10_seh_finally", {"rcx": 5, "rdx": OUT},
                   memory=[(OUT, b"\0" * 4)], expected=15, writes=True)
    [counter] = [item for item in executed["written_ranges"]["items"] if int(item["address"], 16) == OUT]
    assert counter["length"] == 4 and counter["hex"] == "01000000", counter
    return 18


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve(strict=True)
    fixtures = args.fixtures.resolve(strict=True)
    for name, prefix, arm, debug in (
        ("quality-arm64", "_", True, False), ("quality-x86_64", "_", False, False),
        ("quality-elf-dwarf", "", False, True), ("quality-elf-line-tables", "", False, False),
    ):
        both(zeus, fixtures / name, lambda call: native_quality(call, prefix, arm, debug))
    for level in (0, 2):
        both(zeus, fixtures / f"seh-O{level}.exe", seh)


if __name__ == "__main__":
    main()
