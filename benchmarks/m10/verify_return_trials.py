"""Verify caller-side return trials with no DWARF or loaded declarations."""

import argparse
from pathlib import Path
import subprocess

from verify_semantics import both


def verify(call, prefix, arm):
    def recover(name):
        result = call("zeus_decompile_ssa", {
            "location": prefix + "m10_trial_" + name,
            "hir_page": {"limit": 32},
        })
        return (result["hir"], "\n".join(row["text"] for row in result["lines"]))

    source_unknown = {"kind": "unknown"}
    pointer = {"kind": "concrete", "value": {"Pointer": "Void"}}
    integer = "x0" if arm else "rax"
    scalar_float = "v0" if arm else "xmm0"

    void, rendered = recover("void")
    trial = void["return_evidence"]
    assert trial["kind"] == "caller_discard" and trial["register"] == integer, trial
    assert len(trial["call_sites"]) == 1 and void["return_type"] == source_unknown, void
    assert "return; // " in rendered and "recovered direct callers" in rendered, rendered

    ignored, rendered = recover("ignored_pointer")
    expected_ignored = "caller_discard" if arm else "register_definition"
    assert ignored["return_evidence"]["kind"] == expected_ignored, ignored
    assert ignored["return_type"] == (source_unknown if arm else pointer), ignored
    assert "return;" in rendered if arm else "return arg0;" in rendered, rendered

    branch, rendered = recover("branch_pointer")
    expected_branch = "caller_use" if arm else "register_definition"
    assert branch["return_evidence"]["kind"] == expected_branch, branch
    assert branch["return_type"] == pointer and "return arg0;" in rendered, (branch, rendered)
    if arm:
        assert len(branch["return_evidence"]["call_sites"]) == 1, branch

    forwarded, _ = recover("forwarded_pointer")
    assert forwarded["return_evidence"]["kind"] == (
        "unresolved" if arm else "register_definition"
    ), forwarded
    assert forwarded["return_type"] == (source_unknown if arm else pointer), forwarded

    written, rendered = recover("written_result")
    assert written["return_evidence"] == {"kind": "register_definition", "register": integer}, written
    assert "return arg1 + 0x13;" in rendered, rendered

    floating, rendered = recover("fp_identity")
    trial = floating["return_evidence"]
    assert trial["kind"] == "caller_use" and trial["register"] == scalar_float, trial
    assert len(trial["call_sites"]) == 1 and not floating["declared_signature"], floating
    assert floating["return_type"] == {"kind": "concrete", "value": {"Float": {"bits": 64}}}, floating
    assert "return;" not in rendered, rendered

    unobserved, rendered = recover("unobserved")
    assert unobserved["return_evidence"]["kind"] == "unresolved", unobserved
    assert unobserved["return_type"] == source_unknown and "return value unresolved" in rendered, unobserved
    return 19 if arm else 18


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("fixtures", type=Path)
    args = parser.parse_args()
    zeus, fixtures = args.zeus.resolve(strict=True), args.fixtures.resolve(strict=True)
    subprocess.run([fixtures / "return-trials-arm64"], check=True, timeout=30)
    for name, prefix, arm in (
        ("return-trials-arm64", "_", True),
        ("return-trials-x86_64", "_", False),
        ("return-trials-elf-x86_64", "", False),
    ):
        binary = fixtures / name
        if name == "return-trials-elf-x86_64" and not binary.exists():
            continue
        both(zeus, binary, lambda call: verify(call, prefix, arm))


if __name__ == "__main__":
    main()
