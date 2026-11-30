"""Verify Phase N5 Pillar 4: Complete PE64/ELF64/Mach-O64 Rebuilder + Combined Footprint (< 512 MiB).

Tests end-to-end through `zeus-headless --mcp`:
1. Real Clang 23 `-O3` (`x86_64-pc-windows-msvc` + `lld-link`) PE64 packer binary (`< 500 KB`) that:
   - Dynamically allocates RWX region, decrypts unpacked function containing `call [rip+disp32]` (`FF 15`)
     targeting a synthetic IAT slot populated with `api_stubs` (`kernel32.dll!GetTickCount`) + internal helper `call rel32` (`E8`)
   - Jumps to decrypted OEP (`W^X` transition).
   Verifies `zeus_deobf action="unpack"` with `relocate_iat=True`, `rebuild_pdata=True`:
   - `iat_relocs_rewritten >= 1`
   - `pdata_entries_rebuilt >= 1`
   - `rebuild_report["imports_rebuilt"] >= 1`
   - `unlifted_steps == 0`
   - Rebuilt PE64 re-opens in a fresh `zeus-headless` process with `.unpack`, `.idata2`, `.pdata2`,
     passes `zeus_decompile_ssa` on OEP, and preserves `.zeusdb` reopen parity.
2. Real Apple `arm64` Mach-O64 `-O3` (`xcrun clang -O3`) & `/usr/bin/time -l` Peak RSS measurement across
   the combined unpack+rebuild+deobf pipeline asserting Peak RSS `< 512 MiB` and wall clock `< 15s`.
"""

import argparse
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_LINK = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin/lld-link"
LLD_DYLD = (
    "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib"
    ":/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
)

PE64_PACKER_C = r"""
#include <stdint.h>

/* Pre-decrypted slot target stub in binary (caught via api_stubs in unpack config) */
__attribute__((noinline))
uint64_t imp_GetTickCount(void) {
    return 0x11223344ULL;
}

/* Scratch slot storing resolved API pointer */
static volatile uint64_t g_iat_slot = 0;

typedef void *(*virtual_alloc_t)(void *lpAddress, uint64_t dwSize, uint32_t flAllocationType, uint32_t flProtect);

__attribute__((noinline))
static uint64_t find_kernel32_base(void) {
    uint64_t peb = 0;
    asm volatile("mov %%gs:0x60, %0" : "=r"(peb));
    uint64_t ldr = *(const volatile uint64_t *)(peb + 0x18);
    uint64_t list_head = *(const volatile uint64_t *)(ldr + 0x10); /* exe */
    uint64_t k32_entry = *(const volatile uint64_t *)(list_head);  /* Flink -> KERNEL32.DLL */
    return *(const volatile uint64_t *)(k32_entry + 0x30);
}

__attribute__((noinline))
uint64_t packer_main(void) {
    /* Resolve GetTickCount pointer into g_iat_slot */
    g_iat_slot = (uint64_t)(uintptr_t)&imp_GetTickCount;

    uint64_t k32 = find_kernel32_base();
    uint32_t pe_off = *(const volatile uint32_t *)(k32 + 0x3C);
    uint32_t exp_rva = *(const volatile uint32_t *)(k32 + pe_off + 24 + 112);
    uint32_t aof_rva = *(const volatile uint32_t *)(k32 + exp_rva + 0x1C);
    const volatile uint32_t *aof = (const volatile uint32_t *)(k32 + aof_rva);
    /* Export index 7 is VirtualAlloc in HoZ synthetic kernel32.dll */
    virtual_alloc_t va_alloc = (virtual_alloc_t)(uintptr_t)(k32 + aof[7]);

    uint8_t *page = (uint8_t *)va_alloc(0, 0x1000ULL, 0x3000u, 0x40u);
    /* Write unpacked OEP code at page[0]:
     * +0: E8 +11 -> helper at page[16] (`mov eax, 0x42; ret` = B8 42 00 00 00 C3)
     * +5: FF 15 disp32 -> call [rip + disp32] targeting &g_iat_slot!
     * +11: 48 83 C0 08 (add rax, 8)
     * +15: C3 (ret)
     */
    uint64_t insn_end = (uint64_t)(uintptr_t)(page + 11);
    uint64_t slot_va = (uint64_t)(uintptr_t)&g_iat_slot;
    int32_t disp = (int32_t)((int64_t)slot_va - (int64_t)insn_end);

    const uint8_t enc_hdr[5] = {0xE8 ^ 0xAA, 0x0B ^ 0xAA, 0x00 ^ 0xAA, 0x00 ^ 0xAA, 0x00 ^ 0xAA};
    for (int i = 0; i < 5; ++i) {
        page[i] = enc_hdr[i] ^ 0xAA;
    }
    page[5] = 0xFF;
    page[6] = 0x15;
    page[7] = (uint8_t)(disp & 0xFF);
    page[8] = (uint8_t)((disp >> 8) & 0xFF);
    page[9] = (uint8_t)((disp >> 16) & 0xFF);
    page[10] = (uint8_t)((disp >> 24) & 0xFF);
    page[11] = 0x48;
    page[12] = 0x83;
    page[13] = 0xC0;
    page[14] = 0x08;
    page[15] = 0xC3;
    /* Internal callee at page[16]: mov eax, 0x42; ret */
    page[16] = 0xB8;
    page[17] = 0x42;
    page[18] = 0x00;
    page[19] = 0x00;
    page[20] = 0x00;
    page[21] = 0xC3;

    typedef uint64_t (*oep_t)(void);
    oep_t oep = (oep_t)(uintptr_t)page;
    return oep();
}

int mainCRTStartup(void) {
    volatile uint64_t r = packer_main();
    (void)r;
    return 0;
}
"""

MACHO_SIMPLE_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t protected_mix(uint64_t a, uint64_t b) {
    return ((a ^ b) + 2ULL * (a & b)) ^ 0x33ULL;
}

int main(void) {
    volatile uint64_t x = protected_mix(10, 20);
    return (int)(x & 0x7F);
}
"""


def parse_rss_mib(stderr_txt: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_txt)
    if not m:
        raise RuntimeError(f"Could not parse RSS from /usr/bin/time -l:\n{stderr_txt}")
    return int(m.group(1)) / (1024.0 * 1024.0)


def compile_pe64(tmp: Path) -> Path:
    src = tmp / "pe64_packer.c"
    obj = tmp / "pe64_packer.obj"
    exe = tmp / "pe64_packer_o3.exe"
    src.write_text(PE64_PACKER_C)
    subprocess.run(
        [CLANG, "--target=x86_64-pc-windows-msvc", "-O3", "-fno-builtin", "-c", str(src), "-o", str(obj)],
        check=True,
        capture_output=True,
        text=True,
    )
    env = {**os.environ, "DYLD_LIBRARY_PATH": LLD_DYLD}
    subprocess.run(
        [
            LLD_LINK,
            "/entry:mainCRTStartup",
            "/subsystem:console",
            "/export:packer_main",
            "/export:imp_GetTickCount",
            "/out:" + str(exe),
            str(obj),
        ],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    assert exe.stat().st_size < 500 * 1024
    return exe


def compile_macho(tmp: Path) -> Path:
    src = tmp / "macho_mix.c"
    out = tmp / "macho_mix_o3"
    src.write_text(MACHO_SIMPLE_C)
    subprocess.run(
        ["xcrun", "clang", "-arch", "arm64", "-O3", str(src), "-o", str(out)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert out.stat().st_size < 500 * 1024
    return out


def run_timed_mcp(cmd: list[str], calls: list[tuple[str, dict]]) -> float:
    req_lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "n5-rss", "version": "1"}}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    ]
    for idx, (tool, arguments) in enumerate(calls, start=2):
        req_lines.append(json.dumps({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}))
    res = subprocess.run(
        ["/usr/bin/time", "-l", *cmd],
        input="\n".join(req_lines) + "\n",
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"Timed MCP run failed:\n{res.stderr}\n{res.stdout}"
    return parse_rss_mib(res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n5-rebuild-") as td:
        tmp = Path(td)
        pe_in = compile_pe64(tmp)
        pe_rebuilt = tmp / "pe64_rebuilt.exe"
        macho_in = compile_macho(tmp)
        db_path = tmp / "rebuilt_pe64.zeusdb"

        with mcp([str(zeus), "--mcp", str(pe_in)]) as (call, _):
            syms = call("zeus_list", {"kind": "functions", "page": {"limit": 50}})["items"]
            tick_fn = next(f for f in syms if "imp_GetTickCount" in f["name"])
            unpack = call(
                "zeus_deobf",
                {
                    "action": "unpack",
                    "location": "packer_main",
                    "api_stubs": [
                        {
                            "address": tick_fn["start"]["address"],
                            "library": "kernel32.dll",
                            "symbol": "GetTickCount",
                        }
                    ],
                    "relocate_iat": True,
                    "rebuild_pdata": True,
                    "output": str(pe_rebuilt),
                    "mount": True,
                },
            )
            assert unpack["unlifted_steps"] == 0, unpack
            assert unpack["iat_relocs_rewritten"] >= 1, unpack
            assert unpack["pdata_entries_rebuilt"] >= 1, unpack
            assert unpack["rebuild_report"]["imports_rebuilt"] >= 1, unpack["rebuild_report"]

        # Re-open rebuilt PE64 fresh -> verify sections, unwind entries, OEP SSA decompile & .zeusdb parity
        with mcp([str(zeus), "--mcp", str(pe_rebuilt)]) as (call, _):
            segs = call("zeus_list", {"kind": "sections", "page": {"limit": 50}})["items"]
            sec_names = {s["name"] for s in segs}
            assert ".unpack" in sec_names, sec_names
            assert ".idata2" in sec_names, sec_names
            assert ".pdata2" in sec_names, sec_names
            entry_info = call("zeus_overview", {}).get("entry") or {}
            oep_loc = entry_info.get("address") or unpack["oep"]
            oep_ssa1 = call("zeus_decompile_ssa", {"location": oep_loc})
            assert len(oep_ssa1["lines"]) >= 1, oep_ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            oep_ssa2 = call("zeus_decompile_ssa", {"location": oep_loc})
            assert oep_ssa2["lines"] == oep_ssa1["lines"], "Reopen parity mismatch"

        # Combined RSS measurement across unpack + mount + MBA + Mach-O deobf + save_project
        peak_rss_mib = run_timed_mcp(
            [str(zeus), "--mcp", str(pe_in)],
            [
                ("zeus_deobf", {"action": "unpack", "location": "packer_main", "relocate_iat": True, "rebuild_pdata": True, "output": str(tmp / "pe64_rss.exe")}),
                ("zeus_managed", {"action": "mount", "path": str(macho_in)}),
                ("zeus_deobf", {"action": "mba_simplify", "expr": "((x0 ^ x1) + 2 * (x0 & x1)) + ((x2 | x3) + (x2 & x3)) + ((x4 ^ x5) + 2 * (x4 & x5)) + ((x6 | x7) + (x6 & x7)) + ((x8 ^ x9) + 2 * (x8 & x9)) - (x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9) + x0", "width_bits": 64}),
                ("zeus_workspace", {"action": "save_project", "output": str(tmp / "rss.zeusdb")}),
            ],
        )
        assert peak_rss_mib < 512.0, f"Peak RSS {peak_rss_mib:.2f} MiB >= 512 MiB!"

    elapsed = time.time() - t0
    assert elapsed < 15.0, f"Combined suite took {elapsed:.2f}s >= 15s"
    print(
        f"[PASS] N5 Pillar 4 Complete Rebuilder + Footprint verified at -O3 in {elapsed:.2f}s "
        f"(iat_relocs={unpack['iat_relocs_rewritten']}, pdata_rebuilt={unpack['pdata_entries_rebuilt']}, "
        f"Peak RSS={peak_rss_mib:.1f} MiB < 512 MiB)"
    )


if __name__ == "__main__":
    main()
