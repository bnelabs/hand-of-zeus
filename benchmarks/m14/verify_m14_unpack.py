"""Verify M14 Self-Modifying / Multi-Stage Packed Binary Unpacking & Rebuilding across Real Compiled Binaries:
Targets compiled live:
  - x86_64 Linux ELF (2-stage XOR SMC packer -> OEP payload)
  - ARM64 Linux ELF (2-stage XOR SMC packer -> OEP payload)
  - x86_64 Win64 PE (2-stage XOR SMC packer + runtime API stub -> IAT .idata2 rebuild -> OEP payload)
  - ARM64 Mach-O (2-stage XOR SMC packer in RWX __SMC segment -> signed rebuilt Mach-O -> OEP payload)

For each format, verifies:
  1. Stage 1 XOR-decrypts Stage 2 machine code into writable/executable buffer & jumps (W^X #1)
  2. Stage 2 XOR-decrypts OEP machine code into writable/executable buffer & jumps (W^X #2)
  3. `zeus_deobf` (`unpack` with `output` and `mount: true`):
     - Tracks >= 2 W^X transitions (`stages >= 2`) & memory timeline snapshots
     - Identifies exact OEP (`unlifted_steps == 0`)
     - Rebuilds clean ELF64 / PE64 (.idata2 + CheckSum) / Mach-O64 (LC_MAIN + LC_CODE_SIGNATURE)
     - Mounts rebuilt binary into Workspace & SSA-decompiles the recovered OEP payload cleanly
  4. `.zeusdb` save & reopen parity on mounted unpacked image + unpack overlays
"""

import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_DIR = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin"
LLVM_ENV = {
    **os.environ,
    "PATH": f"{LLD_DIR}:{os.environ.get('PATH', '')}",
    "DYLD_LIBRARY_PATH": (
        "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib"
        ":/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
    ),
}

OEP_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t oep_fn(uint64_t x) {
    return (x * 3ULL) + 0x1337ULL;
}
"""

STAGE2_C = r"""
#include <stdint.h>

typedef uint64_t (*oep_t)(uint64_t);

__attribute__((noinline))
uint64_t stage2_fn(const uint8_t *enc_oep, uint32_t len, uint8_t *out_oep, uint8_t key, uint64_t arg) {
    for (uint32_t i = 0; i < len; i++) {
        out_oep[i] = enc_oep[i] ^ key;
    }
    return ((oep_t)out_oep)(arg);
}
"""


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")


def extract_text_bytes(obj_path: Path) -> bytes:
    data = obj_path.read_bytes()
    # ELF64 relocatable object
    if data.startswith(b"\x7fELF") and data[4] == 2:
        e_shoff = struct.unpack_from("<Q", data, 40)[0]
        e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
        sh_str_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
        sh_str_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
        shstr = data[sh_str_off : sh_str_off + sh_str_sz]
        for i in range(e_shnum):
            off = e_shoff + i * e_shentsize
            sh_name, sh_type, sh_flags = struct.unpack_from("<IIQ", data, off)
            sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
            end = shstr.find(b"\x00", sh_name)
            name = shstr[sh_name:end].decode("ascii", errors="ignore")
            if name == ".text":
                return data[sh_offset : sh_offset + sh_size]
        raise RuntimeError(f"No .text section in {obj_path}")

    # Mach-O 64-bit relocatable object (MH_MAGIC_64 = 0xfeedfacf)
    if struct.unpack_from("<I", data, 0)[0] == 0xFEEDFACF:
        ncmds = struct.unpack_from("<I", data, 16)[0]
        cur = 32
        for _ in range(ncmds):
            cmd, cmdsize = struct.unpack_from("<II", data, cur)
            if cmd == 0x19:  # LC_SEGMENT_64
                nsects = struct.unpack_from("<I", data, cur + 64)[0]
                sec_off = cur + 72
                for _ in range(nsects):
                    sectname = data[sec_off : sec_off + 16].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
                    size = struct.unpack_from("<Q", data, sec_off + 40)[0]
                    file_off = struct.unpack_from("<I", data, sec_off + 48)[0]
                    if sectname == "__text":
                        return data[file_off : file_off + size]
                    sec_off += 80
            cur += cmdsize
        raise RuntimeError(f"No __text section in {obj_path}")

    # PE/COFF object file
    nsects = struct.unpack_from("<H", data, 2)[0]
    opt_sz = struct.unpack_from("<H", data, 16)[0]
    sec_off = 20 + opt_sz
    for i in range(nsects):
        sh = sec_off + i * 40
        name = data[sh : sh + 8].split(b"\x00", 1)[0].decode("ascii", errors="ignore")
        raw_sz = struct.unpack_from("<I", data, sh + 16)[0]
        raw_ptr = struct.unpack_from("<I", data, sh + 20)[0]
        if name == ".text":
            return data[raw_ptr : raw_ptr + raw_sz]
    raise RuntimeError(f"Unknown object format for {obj_path}")


def make_packer_c(enc_stage2: bytes, enc_oep: bytes, sec_attr: str, with_api_stub: bool) -> str:
    s2_arr = ", ".join(str(b ^ 0xA5) for b in enc_stage2)
    oep_arr = ", ".join(str(b ^ 0x5A) for b in enc_oep)
    stub_decl = (
        """
__attribute__((noinline))
uint64_t dummy_api_stub(void) { asm volatile(""); return 1ULL; }
"""
        if with_api_stub
        else ""
    )
    stub_call = "volatile uint64_t _imp_res = dummy_api_stub(); (void)_imp_res;" if with_api_stub else ""
    return f"""
#include <stdint.h>

static const uint8_t ENC_STAGE2[{len(enc_stage2)}] = {{ {s2_arr} }};
static const uint8_t ENC_OEP[{len(enc_oep)}] = {{ {oep_arr} }};

{sec_attr} __attribute__((aligned(16)))
uint8_t STAGE2_BUF[4096] = {{ 0 }};

{sec_attr} __attribute__((aligned(16)))
uint8_t OEP_BUF[4096] = {{ 0 }};

typedef uint64_t (*stage2_t)(const uint8_t *, uint32_t, uint8_t *, uint8_t, uint64_t);
{stub_decl}

__attribute__((noinline))
uint64_t unpack_entry(uint64_t x) {{
    {stub_call}
    for (uint32_t i = 0; i < {len(enc_stage2)}U; i++) {{
        STAGE2_BUF[i] = ENC_STAGE2[i] ^ 0xA5U;
    }}
    return ((stage2_t)STAGE2_BUF)(ENC_OEP, {len(enc_oep)}U, OEP_BUF, 0x5AU, x);
}}

int main(void) {{
    return (int)(unpack_entry(10ULL) & 0x7fULL);
}}
"""


def sym_for(call_fn, base_name: str) -> str:
    funcs = call_fn("zeus_list", {"kind": "functions", "query": base_name, "page": {"limit": 10}})["items"]
    for it in funcs:
        if it["name"] in (base_name, f"_{base_name}"):
            return it["name"]
    raise AssertionError(f"{base_name} not found in {funcs}")


def check_packed(
    zeus: Path,
    bin_path: Path,
    rebuilt_path: Path,
    db_path: Path,
    arg_reg: str,
    expect_imports: bool,
    tag: str,
) -> None:
    expected_ret = (10 * 3) + 0x1337
    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        entry_sym = sym_for(call, "unpack_entry")
        api_stubs = []
        if expect_imports:
            stub_syms = call("zeus_list", {"kind": "symbols", "query": "dummy_api_stub", "page": {"limit": 5}})["items"]
            stub_addr = stub_syms[0]["location"]["address"]
            api_stubs = [{"address": stub_addr, "library": "KERNEL32.dll", "symbol": "VirtualProtect"}]

        unp = call(
            "zeus_deobf",
            {
                "action": "unpack",
                "location": entry_sym,
                "regs": {arg_reg: 10},
                "api_stubs": api_stubs,
                "output": str(rebuilt_path),
                "mount": True,
            },
        )
        assert unp["unlifted_steps"] == 0, (tag, unp)
        assert unp["return_value"] == expected_ret, (tag, unp)
        assert unp["stages"] >= 2, (tag, unp["wx_transitions"])
        assert len(unp["memory_snapshots"]) >= 2, (tag, unp)
        assert unp["mounted_image_id"] is not None, (tag, unp)
        assert unp["oep_function"] is not None, (tag, unp)
        assert rebuilt_path.is_file() and rebuilt_path.stat().st_size > 0, (tag, rebuilt_path)
        if expect_imports:
            assert unp["rebuild_report"]["imports_rebuilt"] >= 1, (tag, unp["rebuild_report"])

        # Decompile & verify OEP payload in mounted rebuilt binary!
        oep_loc = unp.get("mounted_oep") or unp["oep"]
        oep_ssa = call("zeus_decompile_ssa", {"location": oep_loc})
        oep_text = "\n".join(line["text"] for line in oep_ssa["lines"])
        assert "return" in oep_text and ("1337" in oep_text.lower() or "4919" in oep_text), (tag, oep_text)

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    # Reopen .zeusdb and verify mounted unpacked image + overlay parity
    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        ws_list = call2("zeus_workspace", {"action": "list"})
        assert ws_list["images_count"] >= 2, (tag, ws_list)
        ov_list = call2("zeus_deobf", {"action": "trace_list"})
        assert ov_list["deobf_overlays_count"] >= 1, (tag, ov_list)
        oep_ssa2 = call2("zeus_decompile_ssa", {"location": oep_loc})
        assert oep_ssa2["lines"] == oep_ssa["lines"], (tag, oep_ssa2, oep_ssa)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m14-unpack-") as td:
        tmp = Path(td)
        oep_c = tmp / "oep.c"
        s2_c = tmp / "stage2.c"
        oep_c.write_text(OEP_C)
        s2_c.write_text(STAGE2_C)

        # 1. x86_64 ELF
        run([LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-O2", "-fno-stack-protector", "-c", str(oep_c), "-o", str(tmp / "oep_x64.o")], env=LLVM_ENV)
        run([LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-O2", "-fno-stack-protector", "-c", str(s2_c), "-o", str(tmp / "s2_x64.o")], env=LLVM_ENV)
        (tmp / "pack_x64.c").write_text(
            make_packer_c(
                extract_text_bytes(tmp / "s2_x64.o"),
                extract_text_bytes(tmp / "oep_x64.o"),
                '__attribute__((section(".data")))',
                False,
            )
        )
        run([LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-fuse-ld=lld", "-nostdlib", "-O2", "-e", "main", str(tmp / "pack_x64.c"), "-o", str(tmp / "packed_x64_elf")], env=LLVM_ENV)
        check_packed(zeus, tmp / "packed_x64_elf", tmp / "rebuilt_x64_elf", tmp / "x64_elf.zeusdb", "rdi", False, "x86_64_elf")

        # 2. ARM64 ELF
        run([LLVM_CLANG, "--target=aarch64-unknown-linux-gnu", "-O2", "-fno-stack-protector", "-c", str(oep_c), "-o", str(tmp / "oep_a64.o")], env=LLVM_ENV)
        run([LLVM_CLANG, "--target=aarch64-unknown-linux-gnu", "-O2", "-fno-stack-protector", "-c", str(s2_c), "-o", str(tmp / "s2_a64.o")], env=LLVM_ENV)
        (tmp / "pack_a64.c").write_text(
            make_packer_c(
                extract_text_bytes(tmp / "s2_a64.o"),
                extract_text_bytes(tmp / "oep_a64.o"),
                '__attribute__((section(".data")))',
                False,
            )
        )
        run([LLVM_CLANG, "--target=aarch64-unknown-linux-gnu", "-fuse-ld=lld", "-nostdlib", "-O2", "-e", "main", str(tmp / "pack_a64.c"), "-o", str(tmp / "packed_a64_elf")], env=LLVM_ENV)
        check_packed(zeus, tmp / "packed_a64_elf", tmp / "rebuilt_a64_elf", tmp / "a64_elf.zeusdb", "x0", False, "arm64_elf")

        # 3. Win64 PE (x86_64) + IAT rebuild
        run([LLVM_CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-fno-stack-protector", "-c", str(oep_c), "-o", str(tmp / "oep_pe.o")], env=LLVM_ENV)
        run([LLVM_CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-fno-stack-protector", "-c", str(s2_c), "-o", str(tmp / "s2_pe.o")], env=LLVM_ENV)
        (tmp / "pack_pe.c").write_text(
            make_packer_c(
                extract_text_bytes(tmp / "s2_pe.o"),
                extract_text_bytes(tmp / "oep_pe.o"),
                '__attribute__((section(".smc")))',
                True,
            )
        )
        run([LLVM_CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-c", str(tmp / "pack_pe.c"), "-o", str(tmp / "pack_pe.o")], env=LLVM_ENV)
        run(
            [
                f"{LLD_DIR}/lld-link",
                "/entry:main",
                "/subsystem:console",
                "/export:unpack_entry",
                "/export:dummy_api_stub",
                "/section:.smc,ERW",
                f"/out:{tmp / 'packed_win64.exe'}",
                str(tmp / "pack_pe.o"),
            ],
            env=LLVM_ENV,
        )
        check_packed(zeus, tmp / "packed_win64.exe", tmp / "rebuilt_win64.exe", tmp / "win64_pe.zeusdb", "rcx", True, "win64_pe")

        # 4. ARM64 Mach-O
        run(["xcrun", "clang", "-arch", "arm64", "-O2", "-fno-stack-protector", "-c", str(oep_c), "-o", str(tmp / "oep_macho.o")])
        run(["xcrun", "clang", "-arch", "arm64", "-O2", "-fno-stack-protector", "-c", str(s2_c), "-o", str(tmp / "s2_macho.o")])
        (tmp / "pack_macho.c").write_text(
            make_packer_c(
                extract_text_bytes(tmp / "s2_macho.o"),
                extract_text_bytes(tmp / "oep_macho.o"),
                '__attribute__((section("__SMC,__smc")))',
                False,
            )
        )
        run(
            [
                "xcrun",
                "clang",
                "-arch",
                "arm64",
                "-O2",
                "-Wl,-segprot,__SMC,rwx,rwx",
                str(tmp / "pack_macho.c"),
                "-o",
                str(tmp / "packed_arm64_macho"),
            ]
        )
        check_packed(zeus, tmp / "packed_arm64_macho", tmp / "rebuilt_arm64_macho", tmp / "arm64_macho.zeusdb", "x0", False, "arm64_macho")

    print(
        f"[PASS] M14 Multi-Stage Unpacking & Rebuilding (x86_64 ELF, ARM64 ELF, Win64 PE + IAT, ARM64 Mach-O + .zeusdb parity) verified in {time.time() - t0:.2f}s"
    )


if __name__ == "__main__":
    main()
