"""Verify M10 extreme Win64 challenges (RWX rep movsb SMC, VEH Rip decryption, PAGE_GUARD+TF+DR0)."""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile

from verify_posix_extreme import verify_raw_decompile
from verify_semantics import both


def verify_win_extreme(call, zeus):
    # Note: Mode 0 exercises rep movsb copy onto RWX VirtualAlloc page -> inline XOR decrypt -> Stage 2 fallthrough
    m0 = call(
        "zeus_emulate",
        {
            "location": "m10_win_extreme_case",
            "registers": {"rcx": 0},
            "max_steps": 100_000,
            "write_page": {"limit": 20},
        },
    )
    assert m0["unlifted_steps"] == 0, m0
    assert m0["stop_reason"] == {"Returned": 41}, m0

    stage2_bytes = bytes([0x8d, 0x04, 0x09, 0x83, 0xc0, 21, 0xc3])
    items = m0["written_ranges"]["items"]
    assert any(stage2_bytes in bytes.fromhex(item["hex"]) for item in items), items
    verify_raw_decompile(zeus, stage2_bytes, "X86_64", "21")

    m1 = call(
        "zeus_emulate",
        {"location": "m10_win_extreme_case", "registers": {"rcx": 1}, "max_steps": 100_000},
    )
    assert m1["unlifted_steps"] == 0, m1
    assert m1["stop_reason"] == {"Returned": 55}, m1

    m2 = call(
        "zeus_emulate",
        {"location": "m10_win_extreme_case", "registers": {"rcx": 2}, "max_steps": 100_000},
    )
    assert m2["unlifted_steps"] == 0, m2
    assert m2["stop_reason"] == {"Returned": 1239}, m2
    return 6


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve(strict=True)
    here = Path(__file__).resolve().parent
    lld_dir = Path("/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin")

    with tempfile.TemporaryDirectory(prefix="hoz-m10-win-ext-") as d:
        out = Path(d)
        wrap = out / "lld-link-wrap"
        wrap.write_text(
            "#!/opt/homebrew/bin/python3\n"
            "import os, sys\n"
            "e = dict(os.environ)\n"
            'e["DYLD_LIBRARY_PATH"] = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib:/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"\n'
            f'os.execve("{lld_dir / "lld-link"}", ["{lld_dir / "lld-link"}"] + sys.argv[1:], e)\n'
        )
        wrap.chmod(0o755)
        env = dict(os.environ)
        env["M10_CLANG"] = "/opt/homebrew/opt/llvm/bin/clang"
        env["M10_DLLTOOL"] = "/opt/homebrew/opt/llvm/bin/llvm-dlltool"
        subprocess.run(
            ["bash", str(here / "build_windows_extreme.sh"), str(out), str(wrap)],
            check=True,
            env=env,
        )
        exe = out / "windows-extreme.exe"
        assert exe.stat().st_size < 32_768, exe.stat().st_size
        both(zeus, exe, lambda call: verify_win_extreme(call, zeus))


if __name__ == "__main__":
    main()
