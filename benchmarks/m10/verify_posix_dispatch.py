"""Verify cross-OS POSIX signal dispatch & Itanium C++ EH natively and in direct/indexed HoZ."""

import argparse
from pathlib import Path
import subprocess
import tempfile

from verify_semantics import both


def run_case(call, name, arg_reg, mode):
    return call(
        "zeus_emulate",
        {
            "location": name,
            "registers": {arg_reg: mode},
            "max_steps": 100_000,
        },
    )


def verify_c_binary(call, is_macho, is_x86):
    prefix = "_" if is_macho else ""
    arg_reg = "rdi" if is_x86 else "x0"
    entry = call("zeus_overview", {})["entry"]["address"]
    full = call("zeus_emulate", {"location": entry, "max_steps": 200_000})
    assert full["unlifted_steps"] == 0, full
    want_entry = {"Returned": 0} if is_macho else {"Exited": 0}
    assert full["stop_reason"] == want_entry, full

    sum_res = call("zeus_emulate", {"location": f"{prefix}posix_main", "max_steps": 200_000})
    assert sum_res["unlifted_steps"] == 0, sum_res
    assert sum_res["stop_reason"] == {"Returned": 4495}, sum_res

    expected = {
        0: 100,
        1: 200,
        2: 300,
        3: 400,
        4: 27,
        5: 29,
        6: 2739,
        7: 700,
    }
    for mode, want in expected.items():
        res = run_case(call, f"{prefix}posix_dispatch_case", arg_reg, mode)
        assert res["unlifted_steps"] == 0, (mode, res)
        assert res["stop_reason"] == {"Returned": want}, (mode, res)

    unhandled = run_case(call, f"{prefix}posix_dispatch_case", arg_reg, 8)
    assert "UnhandledPosixSignal" in unhandled["stop_reason"], unhandled
    sig = unhandled["stop_reason"]["UnhandledPosixSignal"]
    assert sig["signal"] == 11 and sig["code"] == 1, sig
    return len(expected) + 3


def verify_cpp_binary(call, is_macho, is_x86):
    prefix = "_" if is_macho else ""
    arg_reg = "rdi" if is_x86 else "x0"
    entry = call("zeus_overview", {})["entry"]["address"]
    full = call("zeus_emulate", {"location": entry, "max_steps": 200_000})
    assert full["unlifted_steps"] == 0, full
    want_entry = {"Returned": 0} if is_macho else {"Exited": 0}
    assert full["stop_reason"] == want_entry, full

    sum_res = call("zeus_emulate", {"location": f"{prefix}cpp_main", "max_steps": 200_000})
    assert sum_res["unlifted_steps"] == 0, sum_res
    assert sum_res["stop_reason"] == {"Returned": 7817}, sum_res

    expected = {
        0: 335,
        1: 433,
        2: 4529,
        3: 2378,
        4: 142,
    }
    for mode, want in expected.items():
        res = run_case(call, f"{prefix}cpp_dispatch_case", arg_reg, mode)
        assert res["unlifted_steps"] == 0, (mode, res)
        assert res["stop_reason"] == {"Returned": want}, (mode, res)

    uncaught = run_case(call, f"{prefix}cpp_dispatch_case", arg_reg, 5)
    assert "UnhandledPosixException" in uncaught["stop_reason"], uncaught
    return len(expected) + 3


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve(strict=True)
    here = Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="hoz-m10-posix-") as d:
        out = Path(d)
        subprocess.run(["bash", str(here / "build_posix_dispatch.sh"), str(out)], check=True)

        # Native macOS execution verification (Apple Silicon ARM64 + Rosetta x86-64)
        for arch in ("arm64", "x86_64"):
            run_prefix = ["arch", "-x86_64"] if arch == "x86_64" else []
            for kind in ("posix_dispatch", "posix_cpp"):
                subprocess.run(run_prefix + [str(out / f"{kind}_{arch}_macho")], check=True)
            print(f"native macOS {arch} C & C++: PASSED")

        # Direct and indexed HoZ verification across Mach-O ARM64, Mach-O x86-64, and Linux x86-64 ELF
        for name, is_macho, is_x86 in (
            ("posix_dispatch_arm64_macho", True, False),
            ("posix_dispatch_x86_64_macho", True, True),
            ("posix_dispatch_x86_64_elf", False, True),
        ):
            both(zeus, out / name, lambda call, m=is_macho, x=is_x86: verify_c_binary(call, m, x))

        for name, is_macho, is_x86 in (
            ("posix_cpp_arm64_macho", True, False),
            ("posix_cpp_x86_64_macho", True, True),
            ("posix_cpp_x86_64_elf", False, True),
        ):
            both(zeus, out / name, lambda call, m=is_macho, x=is_x86: verify_cpp_binary(call, m, x))


if __name__ == "__main__":
    main()
