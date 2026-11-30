"""Verify Phase N5.5 Upgrade 4: Obfuscated IAT Thunk Tracing, Stolen OEP Prefix, Win64 UNWIND_INFO, `.reloc2` & Peak RSS.

Tests end-to-end through `zeus-headless --mcp`:
1. Part A: Real Clang 23 `-O3` (`x86_64-pc-windows-msvc` + `lld-link`) PE64 packer binary (`< 500 KB`) that:
   - Decrypts an OEP region with a real Win64 prologue (`push rbp; push rbx; sub rsp, 0x28; mov rbp, rsp`),
   - Calls through an XOR-encrypted IAT redirection thunk (`mov rax, enc; xor rax, key; jmp rax`) pointing to
     `imp_GetTickCount` AND an `FF 15` (`call [rip+disp32]`) slot AND an absolute 64-bit pointer (`mov rcx, imm64`)
     so `.reloc2` emits `IMAGE_REL_BASED_DIR64` fixups.
   - Verifies `zeus_deobf action="unpack"` with `trace_iat_thunks=True`, `relocate_iat=True`,
     `rebuild_pdata=True`, `rebuild_reloc=True`, `mount=True`:
     * `iat_thunks_traced >= 1`
     * `iat_relocs_rewritten >= 1`
     * `pdata_entries_rebuilt >= 1`
     * `unwind_codes_emitted >= 3`
     * `base_relocs_rebuilt >= 1`
     * `unlifted_steps == 0`
   - Re-opens rebuilt PE64 fresh, asserts `.unpack`, `.idata2`, `.pdata2`, `.reloc2` exist,
     `zeus_decompile_ssa` on OEP succeeds, and `.zeusdb` reopen parity holds.
2. Part B: Real Apple `arm64` `-O3` Mach-O64 (`xcrun clang -O3`) + `/usr/bin/time -l` Peak RSS measurement
   asserting Peak RSS `< 512 MiB` and wall clock `< 15s`.
"""

import argparse
import json
import os
from pathlib import Path
import re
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

PE64_THUNK_PACKER_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t imp_GetTickCount(void) {
    return 0x11223344ULL;
}

static volatile uint64_t g_iat_slot = 0;

typedef void *(*virtual_alloc_t)(void *lpAddress, uint64_t dwSize, uint32_t flAllocationType, uint32_t flProtect);

__attribute__((noinline))
static uint64_t find_kernel32_base(void) {
    uint64_t peb = 0;
    asm volatile("mov %%gs:0x60, %0" : "=r"(peb));
    uint64_t ldr = *(const volatile uint64_t *)(peb + 0x18);
    uint64_t list_head = *(const volatile uint64_t *)(ldr + 0x10);
    uint64_t k32_entry = *(const volatile uint64_t *)(list_head);
    return *(const volatile uint64_t *)(k32_entry + 0x30);
}

__attribute__((noinline))
uint64_t packer_main(void) {
    uint64_t k32 = find_kernel32_base();
    uint32_t pe_off = *(const volatile uint32_t *)(k32 + 0x3C);
    uint32_t exp_rva = *(const volatile uint32_t *)(k32 + pe_off + 24 + 112);
    uint32_t aof_rva = *(const volatile uint32_t *)(k32 + exp_rva + 0x1C);
    const volatile uint32_t *aof = (const volatile uint32_t *)(k32 + aof_rva);
    virtual_alloc_t va_alloc = (virtual_alloc_t)(uintptr_t)(k32 + aof[7]);

    uint8_t *page = (uint8_t *)va_alloc(0, 0x1000ULL, 0x3000u, 0x40u);
    uint64_t slot_va = (uint64_t)(uintptr_t)&g_iat_slot;
    uint64_t target_va = (uint64_t)(uintptr_t)&imp_GetTickCount;
    uint64_t key = 0x55AA331122446688ULL;
    uint64_t enc_va = target_va ^ key;

    /* Point IAT slot to XOR-obfuscated IAT redirection thunk at page[40] */
    g_iat_slot = (uint64_t)(uintptr_t)(page + 40);

    /* Emit OEP at page[0..32] with real Win64 prologue (`UNWIND_INFO` opcodes) + `FF 15` + reloc imm64:
     * +0:  55                   ; push rbp
     * +1:  53                   ; push rbx
     * +2:  48 83 EC 28          ; sub rsp, 0x28
     * +6:  48 89 E5             ; mov rbp, rsp
     * +9:  48 B9 <slot_va:8>    ; movabs rcx, &g_iat_slot  -> reloc2 DIR64 candidate
     * +19: FF 15 disp32         ; call [rip + disp32]      -> g_iat_slot -> page[40] thunk -> imp_GetTickCount
     * +25: 48 83 C4 28          ; add rsp, 0x28
     * +29: 5B                   ; pop rbx
     * +30: 5D                   ; pop rbp
     * +31: C3                   ; ret
     * +32..40: 90..90           ; contiguous NOP pad into thunk
     */
    int p = 0;
    page[p++] = 0x55;
    page[p++] = 0x53;
    page[p++] = 0x48; page[p++] = 0x83; page[p++] = 0xEC; page[p++] = 0x28;
    page[p++] = 0x48; page[p++] = 0x89; page[p++] = 0xE5;
    page[p++] = 0x48; page[p++] = 0xB9;
    for (int i = 0; i < 8; ++i) page[p++] = (uint8_t)((slot_va >> (8 * i)) & 0xFF);

    uint64_t ff15_end = (uint64_t)(uintptr_t)(page + p + 6);
    int32_t disp = (int32_t)((int64_t)slot_va - (int64_t)ff15_end);
    page[p++] = 0xFF; page[p++] = 0x15;
    for (int i = 0; i < 4; ++i) page[p++] = (uint8_t)((disp >> (8 * i)) & 0xFF);

    page[p++] = 0x48; page[p++] = 0x83; page[p++] = 0xC4; page[p++] = 0x28;
    page[p++] = 0x5B;
    page[p++] = 0x5D;
    page[p++] = 0xC3;
    while (p < 40) {
        page[p++] = 0x90;
    }

    /* Contiguous XOR-obfuscated IAT redirection thunk at page[40..65]:
     * 48 B8 <enc_va:8>          ; mov rax, enc_va
     * 48 B9 <key:8>             ; mov rcx, key
     * 48 31 C8                  ; xor rax, rcx
     * FF E0                     ; jmp rax
     */
    page[p++] = 0x48; page[p++] = 0xB8;
    for (int i = 0; i < 8; ++i) page[p++] = (uint8_t)((enc_va >> (8 * i)) & 0xFF);
    page[p++] = 0x48; page[p++] = 0xB9;
    for (int i = 0; i < 8; ++i) page[p++] = (uint8_t)((key >> (8 * i)) & 0xFF);
    page[p++] = 0x48; page[p++] = 0x31; page[p++] = 0xC8;
    page[p++] = 0xFF; page[p++] = 0xE0;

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
uint64_t macho_mix(uint64_t a, uint64_t b) {
    return ((a ^ b) + 2ULL * (a & b)) ^ 0x55ULL;
}

int main(void) {
    volatile uint64_t x = macho_mix(11, 22);
    return (int)(x & 0x7F);
}
"""


def parse_rss_mib(stderr_txt: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_txt)
    if not m:
        raise RuntimeError(f"Could not parse RSS from /usr/bin/time -l:\n{stderr_txt}")
    return int(m.group(1)) / (1024.0 * 1024.0)


def compile_pe64(tmp: Path) -> Path:
    src = tmp / "pe64_thunk_packer.c"
    obj = tmp / "pe64_thunk_packer.obj"
    exe = tmp / "pe64_thunk_packer_o3.exe"
    src.write_text(PE64_THUNK_PACKER_C)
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
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "n55-rss", "version": "1"}}}),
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

    with tempfile.TemporaryDirectory(prefix="zeus-n55-rebuild-") as td:
        tmp = Path(td)
        pe_in = compile_pe64(tmp)
        pe_rebuilt = tmp / "pe64_n55_rebuilt.exe"
        macho_in = compile_macho(tmp)
        db_path = tmp / "rebuilt_n55_pe64.zeusdb"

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
                    "trace_iat_thunks": True,
                    "relocate_iat": True,
                    "rebuild_pdata": True,
                    "rebuild_reloc": True,
                    "output": str(pe_rebuilt),
                    "mount": True,
                },
            )
            assert unpack["unlifted_steps"] == 0, unpack
            assert unpack["iat_thunks_traced"] >= 1, unpack
            assert unpack["iat_relocs_rewritten"] >= 1, unpack
            assert unpack["pdata_entries_rebuilt"] >= 1, unpack
            assert unpack["unwind_codes_emitted"] >= 3, unpack
            assert unpack["base_relocs_rebuilt"] >= 1, unpack

        with mcp([str(zeus), "--mcp", str(pe_rebuilt)]) as (call, _):
            segs = call("zeus_list", {"kind": "sections", "page": {"limit": 50}})["items"]
            sec_names = {s["name"] for s in segs}
            assert ".unpack" in sec_names, sec_names
            assert ".idata2" in sec_names, sec_names
            assert ".pdata2" in sec_names, sec_names
            assert ".reloc2" in sec_names, sec_names
            entry_info = call("zeus_overview", {}).get("entry") or {}
            oep_loc = entry_info.get("address") or unpack["oep"]
            oep_ssa1 = call("zeus_decompile_ssa", {"location": oep_loc})
            assert len(oep_ssa1["lines"]) >= 1, oep_ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            oep_ssa2 = call("zeus_decompile_ssa", {"location": oep_loc})
            assert oep_ssa2["lines"] == oep_ssa1["lines"], "Reopen parity mismatch"

        peak_rss_mib = run_timed_mcp(
            [str(zeus), "--mcp", str(pe_in)],
            [
                (
                    "zeus_deobf",
                    {
                        "action": "unpack",
                        "location": "packer_main",
                        "trace_iat_thunks": True,
                        "relocate_iat": True,
                        "rebuild_pdata": True,
                        "rebuild_reloc": True,
                        "output": str(tmp / "pe64_rss.exe"),
                    },
                ),
                ("zeus_managed", {"action": "mount", "path": str(macho_in)}),
                (
                    "zeus_deobf",
                    {
                        "action": "mba_simplify",
                        "expr": "((x0 & x1) << 1) + (x0 ^ x1)",
                        "width_bits": 64,
                    },
                ),
                ("zeus_workspace", {"action": "save_project", "output": str(tmp / "rss.zeusdb")}),
            ],
        )
        assert peak_rss_mib < 512.0, f"Peak RSS {peak_rss_mib:.2f} MiB >= 512 MiB!"

    elapsed = time.time() - t0
    assert elapsed < 15.0, f"Combined suite took {elapsed:.2f}s >= 15s"
    print(
        f"[PASS] N5.5 Upgrade 4 IAT Thunks + UNWIND_INFO + .reloc2 + Footprint verified at -O3 in {elapsed:.2f}s "
        f"(thunks={unpack['iat_thunks_traced']}, unwind_codes={unpack['unwind_codes_emitted']}, "
        f"relocs={unpack['base_relocs_rebuilt']}, Peak RSS={peak_rss_mib:.1f} MiB < 512 MiB)"
    )


if __name__ == "__main__":
    main()
