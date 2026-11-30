"""Verify Phase N6 Pillar 1: Live x86_64 JIT Basic-Block Stalker & Store-TTD under Rosetta 2 (`arch -x86_64`)."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


X64_STALK_VICTIM_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static volatile uint8_t g_xor_salt = 0x5A;

__attribute__((noinline))
void xor_crypt(uint8_t *buf, size_t n, uint8_t key) {
    uint8_t effective = (uint8_t)(key ^ g_xor_salt ^ 0x5A);
    for (size_t i = 0; i < n; i++) {
        if ((i & 1U) == 0U) {
            buf[i] = (uint8_t)(buf[i] ^ effective);
        } else {
            buf[i] = (uint8_t)(buf[i] ^ effective);
        }
    }
}

typedef void (*cipher_fn_t)(uint8_t *, size_t, uint8_t);

__attribute__((noinline))
int dispatch_job(cipher_fn_t fn, uint8_t *buf, size_t n) {
    fn(buf, n, 0x3C);
    return (int)buf[0];
}

int main(void) {
    const char *plain = "ZEUS_X64_STALK_OK";
    size_t n = strlen(plain) + 1;
    uint8_t *buf = (uint8_t *)malloc(64);
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)plain[i] ^ 0x3C;
    }
    cipher_fn_t f = xor_crypt;
    int r = dispatch_job(f, buf, n);
    printf("buf=0x%llx decoded=%s r=%d\n", (unsigned long long)(uintptr_t)buf, (char *)buf, r);
    int ok = strcmp((char *)buf, plain) == 0;
    free(buf);
    return ok ? 0 : 2;
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n6_x64_stalk_") as tmpdir:
        tmp = Path(tmpdir)

        # 1. Export C probe runtime and compile x86_64 libzeus_probe.dylib
        probe_c = tmp / "zeus_probe.c"
        with mcp([str(zeus), "--mcp"]) as (call, _):
            exp = call("zeus_probe", {"action": "export_runtime_c", "output": str(probe_c)})
            assert exp["bytes"] > 15_000, exp
        probe_dylib = tmp / "libzeus_probe.dylib"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-shared",
                "-fPIC",
                "-Os",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-arch",
                "x86_64",
                str(probe_c),
                "-o",
                str(probe_dylib),
            ],
            check=True,
        )

        # 2. Compile real -O2 x86_64 Mach-O victim and run live under Rosetta 2 with @stalk_ttd
        victim_c = tmp / "victim_x64.c"
        victim_c.write_text(X64_STALK_VICTIM_C)
        victim_bin = tmp / "victim_x64"
        subprocess.run(
            ["xcrun", "clang", "-arch", "x86_64", "-O2", str(victim_c), "-o", str(victim_bin)],
            check=True,
        )

        shm_path = tmp / "x64_stalk.shm"
        env = dict(os.environ)
        env["DYLD_INSERT_LIBRARIES"] = str(probe_dylib)
        env["ZEUS_PROBE_SHM"] = str(shm_path)
        env["ZEUS_PROBE_TARGETS"] = "sym:dispatch_job@stalk_ttd"
        # Run x86_64 Mach-O directly (macOS automatically invokes Rosetta 2 without stripping
        # DYLD_INSERT_LIBRARIES via SIP-protected /usr/bin/arch)
        run = subprocess.run(
            [str(victim_bin)],
            env=env,
            capture_output=True,
            text=True,
            check=True,
        )
        assert "decoded=ZEUS_X64_STALK_OK" in run.stdout, run.stdout
        buf_tok = [tok for tok in run.stdout.split() if tok.startswith("buf=")][0]
        buf_addr = int(buf_tok.split("=")[1], 16)

        # 3. Verify ZEUSPRB1 ring ingestion, TTD MemWrite rollback, emulation (0 unlifted), & .zeusdb parity
        db_path = tmp / "n6_x64_stalk.zeusdb"
        with mcp([str(zeus), "--mcp", str(victim_bin)]) as (call, _):
            ing = call("zeus_probe", {"action": "ingest_ring", "path": str(shm_path), "apply": True})
            assert ing["events_ingested"] >= 3, ing
            fb = ing["feedback"]
            assert len(fb["indirect_calls"]) >= 1, fb

            ttd = call(
                "zeus_ttd",
                {
                    "action": "from_probe_ring",
                    "path": str(shm_path),
                    "arch": "x86_64",
                    "trace_id": "x64_rosetta_stalk",
                    "apply_feedback": True,
                },
            )
            assert ttd["events_count"] >= 3, ttd

            wh = call(
                "zeus_ttd",
                {"action": "watch_history", "address": f"0x{buf_addr:x}", "size": 16},
            )
            assert wh["hits_count"] >= 1, wh

            rev_wh = call(
                "zeus_ttd",
                {
                    "action": "reverse_watchpoint",
                    "address": f"0x{buf_addr:x}",
                    "size": 1,
                },
            )
            # Seek to end first so reverse_watchpoint rewinds from end to the write
            q_end = call("zeus_ttd", {"action": "seek", "seq": ttd["events_count"]})
            assert q_end["seq"] == ttd["events_count"], q_end
            rev_wh = call(
                "zeus_ttd",
                {
                    "action": "reverse_watchpoint",
                    "address": f"0x{buf_addr:x}",
                    "size": 1,
                },
            )
            assert rev_wh["hit"] is not None, rev_wh
            # Ciphertext byte 0 was 'Z' ^ 0x3C = 0x5A ^ 0x3C = 0x66
            assert rev_wh["memory_hex"].lower() == "66", rev_wh

            dec = call("zeus_decompile_ssa", {"location": "dispatch_job"})
            assert len(dec["lines"]) >= 1, dec

            emu = call("zeus_emulate", {"location": "xor_crypt", "max_steps": 64})
            assert emu.get("unlifted_steps", 0) == 0, emu

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            fb2 = call("zeus_probe", {"action": "feedback_status"})
            assert fb2["has_feedback"], fb2
            assert len(fb2["feedback"]["indirect_calls"]) >= 1, fb2
            dec2 = call("zeus_decompile_ssa", {"location": "dispatch_job"})
            assert dec2["lines"] == dec["lines"], "Reopen SSA parity mismatch"

    elapsed = time.perf_counter() - t0
    print(
        f"[PASS] N6 Pillar 1 x86_64 Rosetta 2 @stalk_ttd verified at -O2 in {elapsed:.2f}s "
        f"(events={ing['events_ingested']}, watch_hits={wh['hits_count']}, "
        f"indirect_calls={len(fb['indirect_calls'])}, unlifted=0)"
    )


if __name__ == "__main__":
    main()
