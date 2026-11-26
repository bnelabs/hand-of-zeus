"""Verify M10 extreme POSIX challenges (NanoMites, 3-deep signals, siglongjmp, SMC, MI C++ EH)."""

import argparse
from pathlib import Path
import subprocess
import tempfile

from hoz_probe import mcp
from verify_semantics import both


def run_case(call, name, arg_reg, mode, writes=False):
    args = {
        "location": name,
        "registers": {arg_reg: mode},
        "max_steps": 150_000,
    }
    if writes:
        args["write_page"] = {"limit": 20}
    return call("zeus_emulate", args)


def verify_raw_decompile(zeus, stage2_bytes, arch, want_const):
    with tempfile.NamedTemporaryFile(prefix="hoz-stage2-", suffix=".bin", delete=False) as tf:
        tf.write(stage2_bytes)
        bin_path = Path(tf.name)
    try:
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            ov = call("zeus_overview", {})
            rev = ov["artifact"]["mapping_revision"]
            call(
                "zeus_remap",
                {
                    "revision": rev,
                    "mapping": {
                        "mode": "raw",
                        "architecture": arch,
                        "base": "0x4000",
                        "file_offset": 0,
                        "length": len(stage2_bytes),
                        "entry": 0,
                    },
                },
            )
            dec = call("zeus_decompile_ssa", {"location": "0x4000"})
            text = "\n".join(line["text"] for line in dec["lines"])
            assert "unlifted" not in text, text
            hex_const = hex(int(want_const))
            assert (want_const in text or hex_const in text) and "return" in text, text
    finally:
        bin_path.unlink(missing_ok=True)


def verify_c_binary(call, zeus, is_macho, is_x86):
    prefix = "_" if is_macho else ""
    arg_reg = "rdi" if is_x86 else "x0"
    entry = call("zeus_overview", {})["entry"]["address"]
    full = call("zeus_emulate", {"location": entry, "max_steps": 200_000})
    assert full["unlifted_steps"] == 0, full
    want_entry = {"Returned": 0} if is_macho else {"Exited": 0}
    assert full["stop_reason"] == want_entry, full

    main_res = call("zeus_emulate", {"location": f"{prefix}posix_extreme_main", "max_steps": 200_000})
    assert main_res["unlifted_steps"] == 0, main_res
    assert main_res["stop_reason"] == {"Returned": 17484}, main_res

    expected = {
        0: 135,
        1: 12345,
        2: 4919,
        3: 31,
        4: 37,
    }
    for mode, want in expected.items():
        res = run_case(call, f"{prefix}posix_extreme_case", arg_reg, mode, writes=(mode == 4))
        assert res["unlifted_steps"] == 0, (mode, res)
        assert res["stop_reason"] == {"Returned": want}, (mode, res)
        if mode == 4:
            # Verify runtime-decrypted Stage 2 bytes are recovered and SSA-decompiled cold from RAM
            items = res["written_ranges"]["items"]
            if is_x86:
                stage2_bytes = bytes([0x8d, 0x04, 0x3f, 0x83, 0xc0, 17, 0xc3])
                arch = "X86_64"
            else:
                stage2_bytes = (
                    (0x0b000000).to_bytes(4, "little")
                    + (0x11000000 | (17 << 10)).to_bytes(4, "little")
                    + (0xd65f03c0).to_bytes(4, "little")
                )
                arch = "Arm64"
            assert any(stage2_bytes in bytes.fromhex(item["hex"]) for item in items), items
            verify_raw_decompile(zeus, stage2_bytes, arch, "17")
    return len(expected) + 3


def verify_cpp_binary(call, is_macho, is_x86):
    prefix = "_" if is_macho else ""
    arg_reg = "rdi" if is_x86 else "x0"
    entry = call("zeus_overview", {})["entry"]["address"]
    full = call("zeus_emulate", {"location": entry, "max_steps": 200_000})
    assert full["unlifted_steps"] == 0, full
    want_entry = {"Returned": 0} if is_macho else {"Exited": 0}
    assert full["stop_reason"] == want_entry, full

    main_res = call("zeus_emulate", {"location": f"{prefix}cpp_extreme_main", "max_steps": 200_000})
    assert main_res["unlifted_steps"] == 0, main_res
    assert main_res["stop_reason"] == {"Returned": 556369}, main_res

    expected = {
        0: 459130,
        1: 97239,
    }
    for mode, want in expected.items():
        res = run_case(call, f"{prefix}cpp_extreme_case", arg_reg, mode)
        assert res["unlifted_steps"] == 0, (mode, res)
        assert res["stop_reason"] == {"Returned": want}, (mode, res)
    return len(expected) + 2


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve(strict=True)
    here = Path(__file__).resolve().parent

    with tempfile.TemporaryDirectory(prefix="hoz-m10-posix-ext-") as d:
        out = Path(d)
        subprocess.run(["bash", str(here / "build_posix_extreme.sh"), str(out)], check=True)

        for arch in ("arm64", "x86_64"):
            run_prefix = ["arch", "-x86_64"] if arch == "x86_64" else []
            for kind in ("posix_extreme", "posix_extreme_cpp"):
                p = out / f"{kind}_{arch}_macho"
                assert p.stat().st_size < 80_000, (p, p.stat().st_size)
                subprocess.run(run_prefix + [str(p)], check=True)
            print(f"native macOS {arch} extreme C & C++: PASSED")

        for name, is_macho, is_x86 in (
            ("posix_extreme_arm64_macho", True, False),
            ("posix_extreme_x86_64_macho", True, True),
            ("posix_extreme_x86_64_elf", False, True),
        ):
            assert (out / name).stat().st_size < 80_000, (name, (out / name).stat().st_size)
            both(zeus, out / name, lambda call, m=is_macho, x=is_x86: verify_c_binary(call, zeus, m, x))

        for name, is_macho, is_x86 in (
            ("posix_extreme_cpp_arm64_macho", True, False),
            ("posix_extreme_cpp_x86_64_macho", True, True),
            ("posix_extreme_cpp_x86_64_elf", False, True),
        ):
            assert (out / name).stat().st_size < 80_000, (name, (out / name).stat().st_size)
            both(zeus, out / name, lambda call, m=is_macho, x=is_x86: verify_cpp_binary(call, m, x))


if __name__ == "__main__":
    main()
