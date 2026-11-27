"""Verify M13 Unity IL2CPP (`global-metadata.dat` v29 & v31 + real Clang ARM64 `libil2cpp.so` & Win64 `GameAssembly.dll`) + ReadyToRun PE:
1. Real ARM64 ELF `libil2cpp.so` and real Win64 PE `GameAssembly.dll` with `Il2CppCodeRegistration`,
   `Il2CppMetadataRegistration`, `Il2CppCodeGenModule`, field offset tables, and stripped C# methods.
2. Spec-accurate Unity `global-metadata.dat` v29 and v31 reconstructing C# class/method/field/struct/string-literal overlays.
3. ReadyToRun (R2R) PE with `READYTORUN_HEADER` (`RTR\\0`) + `RuntimeFunctions` + `MethodDefEntryPoints` -> real x64 native code.
4. Verify `zeus_managed apply_il2cpp`, reconstructed native SSA decompilation, ZIR emulation, R2R bridge, and `.zeusdb` parity.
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

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_DIR = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6"
LD_LLD = f"{LLD_DIR}/bin/ld.lld"
LLD_LINK = f"{LLD_DIR}/bin/lld-link"
LLD_ENV = {
    **os.environ,
    "DYLD_LIBRARY_PATH": f"{LLD_DIR}/lib:/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib",
}


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


def build_global_metadata(version: int) -> bytes:
    strings_list = [
        "Assembly-CSharp.dll",  # 0
        "Player",               # 1
        "Game",                 # 2
        "TakeDamage",           # 3
        "GetScore",             # 4
        "health",               # 5
        "mana",                 # 6
        "amount",               # 7
        "a",                    # 8
        "b",                    # 9
    ]
    str_blob = bytearray()
    str_off = {}
    for s in strings_list:
        str_off[s] = len(str_blob)
        str_blob.extend(s.encode("utf-8") + b"\x00")

    literal = "ZeusUnitySecret".encode("utf-8")
    sl_entry = struct.pack("<II", len(literal), 0)

    # Parameters (12 bytes each): nameIndex, token, typeIndex
    params = (
        struct.pack("<III", str_off["amount"], 0x08000001, 0)
        + struct.pack("<III", str_off["a"], 0x08000002, 0)
        + struct.pack("<III", str_off["b"], 0x08000003, 0)
    )
    # Fields (12 bytes each): nameIndex, typeIndex, token
    fields = (
        struct.pack("<III", str_off["health"], 0, 0x04000001)
        + struct.pack("<III", str_off["mana"], 0, 0x04000002)
    )
    # Methods (32 bytes compact in v29/v31):
    # name(0), decl(4), ret(8), pstart(12), gci(16), token(20), flags(24 u16), iflags(26 u16), slot(28 u16), pcount(30 u16)
    m_take = struct.pack("<IIIIIIHHHH", str_off["TakeDamage"], 0, 0, 0, 0xFFFFFFFF, 0x06000001, 0x0006, 0, 0, 1)
    m_score = struct.pack("<IIIIIIHHHH", str_off["GetScore"], 0, 0, 1, 0xFFFFFFFF, 0x06000002, 0x0016, 0, 0, 2)  # static
    methods = m_take + m_score

    # TypeDef (88 bytes in v27..31):
    # name(0), ns(4), byval(8), decl(12), parent(16), elem(20), gci(24), flags(28),
    # fieldStart(32), methodStart(36), eventStart(40), propStart(44), nestedStart(48), ifStart(52), vtStart(56), ifOffStart(60),
    # method_count(64), prop_count(66), field_count(68), event_count(70), nested_count(72), vtable_count(74), ...
    tdef = bytearray(88)
    struct.pack_into("<IIIIIIII", tdef, 0, str_off["Player"], str_off["Game"], 0, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF, 0x00100001)
    struct.pack_into("<IIIIIIII", tdef, 32, 0, 0, 0, 0, 0, 0, 0, 0)
    struct.pack_into("<HHHH", tdef, 64, 2, 0, 2, 0)

    # ImageDef (40 bytes): nameIndex, assemblyIndex, typeStart, typeCount, exportedTypeStart, exportedTypeCount, entryPointIndex, token, customAttrStart, customAttrCount
    img = struct.pack("<IIIIIIIIII", str_off["Assembly-CSharp.dll"], 0, 0, 1, 0, 0, 0xFFFFFFFF, 1, 0, 0)

    # Header: magic, version, then 22 (off, sz) pairs = 8 + 176 = 184 bytes (round to 256)
    hdr_size = 256
    buf = bytearray(hdr_size)
    struct.pack_into("<II", buf, 0, 0xFAB11BAF, version)

    def append_sec(pair_idx: int, data: bytes) -> None:
        off = len(buf)
        buf.extend(data)
        struct.pack_into("<II", buf, 8 + pair_idx * 8, off, len(data))

    append_sec(0, sl_entry)
    append_sec(1, literal)
    append_sec(2, bytes(str_blob))
    append_sec(5, methods)
    append_sec(10, params)
    append_sec(11, fields)
    append_sec(19, bytes(tdef))
    append_sec(20, img)
    return bytes(buf)


IL2CPP_C = r"""
#include <stdint.h>

typedef struct {
    void *klass;
    void *monitor;
    int32_t health;
    int32_t mana;
} Player;

__attribute__((noinline))
static int32_t Player_TakeDamage(Player *self, int32_t amount, void *method_info) {
    (void)method_info;
    self->health -= amount;
    return self->health + self->mana;
}

__attribute__((noinline))
static int32_t Player_GetScore(int32_t a, int32_t b, void *method_info) {
    (void)method_info;
    return (a * 7) + (b ^ 0x22);
}

typedef struct {
    const char *name;
    uint32_t methodPointerCount;
    const void **methodPointers;
} Il2CppCodeGenModule;

static const void *asm_csharp_ptrs[2] = {
    (const void *)&Player_TakeDamage,
    (const void *)&Player_GetScore,
};

static Il2CppCodeGenModule asm_csharp_mod = {
    "Assembly-CSharp.dll",
    2,
    asm_csharp_ptrs,
};

static const Il2CppCodeGenModule *code_gen_modules[1] = {
    &asm_csharp_mod,
};

#ifdef _WIN32
#define ZEUS_EXPORT __declspec(dllexport)
#else
#define ZEUS_EXPORT __attribute__((visibility("default")))
#endif

ZEUS_EXPORT
struct {
    uint64_t codeGenModulesCount;
    const Il2CppCodeGenModule **codeGenModules;
} g_CodeRegistration = {
    1,
    code_gen_modules,
};

static const int32_t player_field_offsets[2] = { 16, 20 };
static const int32_t *all_field_offsets[1] = { player_field_offsets };

ZEUS_EXPORT
struct {
    uint64_t fieldOffsetsCount;
    const int32_t **fieldOffsets;
} g_MetadataRegistration = {
    1,
    all_field_offsets,
};
"""


def build_minimal_r2r_pe(tmp: Path) -> Path:
    # Build a minimal valid Win64 .NET PE32+ with CLI header + ReadyToRun (RTR\0) + compiled x64 function.
    c_file = tmp / "r2r_code.c"
    c_file.write_text("""
#include <stdint.h>
__declspec(dllexport) int64_t r2r_compute(int64_t x, int64_t y) {
    return (x * 9) + (y ^ 0x15);
}
""")
    obj_file = tmp / "r2r_code.obj"
    dll_file = tmp / "r2r_raw.dll"
    run([CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-stack-protector", "-c", str(c_file), "-o", str(obj_file)])
    run([LLD_LINK, "/DLL", "/NOENTRY", "/NODEFAULTLIB", str(obj_file), f"/OUT:{dll_file}"], env=LLD_ENV)

    # Extract compiled machine code from .text section of r2r_raw.dll and build a clean PE32+ with CLI + RTR\0
    raw = bytearray(dll_file.read_bytes())
    pe_off = struct.unpack_from("<I", raw, 0x3C)[0]
    nsec = struct.unpack_from("<H", raw, pe_off + 6)[0]
    opt_sz = struct.unpack_from("<H", raw, pe_off + 20)[0]
    sec_tbl = pe_off + 24 + opt_sz
    text_bytes = b""
    for i in range(nsec):
        off = sec_tbl + i * 40
        if raw[off:off + 5] == b".text":
            rsz, rptr = struct.unpack_from("<II", raw, off + 16)
            text_bytes = bytes(raw[rptr:rptr + rsz])
            break
    assert text_bytes, "missing .text in r2r_raw.dll"

    # Layout:
    # 0x000..0x400: PE headers (.text at RVA 0x1000, raw 0x400)
    # 0x1000 (file 0x400): code | COR20 header | BSJB metadata | RTR\0 header + sections
    sec_rva = 0x1000
    sec_raw = 0x400
    blob = bytearray(text_bytes)
    while len(blob) % 16:
        blob.append(0xCC)

    # Metadata heaps
    strings_heap = b"\x00R2RDemo\x00<Module>\x00Runner\x00Compute\x00"
    s_asm = 1
    s_mod = strings_heap.index(b"<Module>")
    s_cls = strings_heap.index(b"Runner")
    s_mth = strings_heap.index(b"Compute")
    blob_heap = b"\x00\x05\x00\x02\x0A\x0A\x0A\x00"  # sig: 0x00, 2 params, ret i8, arg0 i8, arg1 i8

    # Tables: Module(1), TypeDef(2), MethodDef(1), Assembly(1)
    valid = (1 << 0) | (1 << 2) | (1 << 6) | (1 << 0x20)
    t_hdr = struct.pack("<IBBBBQQIIII", 0, 2, 0, 0, 1, valid, 0, 1, 2, 1, 1)
    # Str=2, Guid=2, Blob=2
    mod_row = struct.pack("<HHHHH", 0, s_mod, 0, 0, 0)
    td_rows = (
        struct.pack("<IHHHHHH", 0, s_mod, 0, 0, 1, 1, 1)
        + struct.pack("<IHHHHHH", 0x100001, s_cls, 0, 0, 1, 1, 1)
    )
    mth_row = struct.pack("<IHHHHH", sec_rva, 0, 0x0096, s_mth, 1, 1)
    asm_row = struct.pack("<IHHHHIHHH", 0x8004, 1, 0, 0, 0, 0, 0, s_asm, 0)
    tables = t_hdr + mod_row + td_rows + mth_row + asm_row

    bsjb_ver = b"v4.0.30319\x00\x00"
    # 3 streams: #~, #Strings, #Blob
    def align4(b: bytes) -> bytes:
        return b + b"\x00" * ((4 - len(b) % 4) % 4)

    stream_hdrs_size = (8 + len(align4(b"#~\x00"))) + (8 + len(align4(b"#Strings\x00"))) + (8 + len(align4(b"#Blob\x00")))
    bsjb_base_len = 16 + len(bsjb_ver) + 4 + stream_hdrs_size
    off_tilde = bsjb_base_len
    off_str = off_tilde + len(tables)
    off_blob = off_str + len(strings_heap)

    bsjb = bytearray()
    bsjb.extend(struct.pack("<IHHII", 0x424A5342, 1, 1, 0, len(bsjb_ver)))
    bsjb.extend(bsjb_ver)
    bsjb.extend(struct.pack("<HH", 0, 3))
    for name, off, data in [(b"#~\x00", off_tilde, tables), (b"#Strings\x00", off_str, strings_heap), (b"#Blob\x00", off_blob, blob_heap)]:
        bsjb.extend(struct.pack("<II", off, len(data)))
        bsjb.extend(align4(name))
    bsjb.extend(tables + strings_heap + blob_heap)

    meta_rva = sec_rva + len(blob)
    blob.extend(bsjb)
    while len(blob) % 8:
        blob.append(0)

    # ReadyToRun RTR\0 header + sections: CompilerId(100), RuntimeFunctions(102), MethodDefEntryPoints(103)
    comp_id = b"R2R CoreCLR 10.0\x00"
    rt_funcs = struct.pack("<III", sec_rva, sec_rva + len(text_bytes), 0)
    m_eps = struct.pack("<III", 1, 0x06000001, 0)  # count=1, token=0x06000001, rt_idx=0

    rtr_rva = sec_rva + len(blob)
    rtr_hdr_len = 16 + 3 * 16
    comp_rva = rtr_rva + rtr_hdr_len
    rt_rva = comp_rva + len(comp_id)
    ep_rva = rt_rva + len(rt_funcs)
    rtr_blob = (
        struct.pack("<IHHI", 0x00525452, 9, 0, 0) + struct.pack("<I", 3)
        + struct.pack("<IIII", 100, comp_rva, len(comp_id), 0)
        + struct.pack("<IIII", 102, rt_rva, len(rt_funcs), 0)
        + struct.pack("<IIII", 103, ep_rva, len(m_eps), 0)
        + comp_id + rt_funcs + m_eps
    )
    # Fix RTR header packing (magic, major, minor, flags, n_sections) = 16 bytes
    rtr_hdr = struct.pack("<IHHII", 0x00525452, 9, 0, 0, 3)
    rtr_blob = (
        rtr_hdr
        + struct.pack("<IIII", 100, comp_rva, len(comp_id), 0)
        + struct.pack("<IIII", 102, rt_rva, len(rt_funcs), 0)
        + struct.pack("<IIII", 103, ep_rva, len(m_eps), 0)
        + comp_id + rt_funcs + m_eps
    )
    blob.extend(rtr_blob)
    while len(blob) % 8:
        blob.append(0)

    cli_rva = sec_rva + len(blob)
    cli_hdr = bytearray(72)
    struct.pack_into("<IHHII", cli_hdr, 0, 72, 2, 5, meta_rva, len(bsjb))
    struct.pack_into("<II", cli_hdr, 16, 1, 0x06000001)
    struct.pack_into("<II", cli_hdr, 64, rtr_rva, len(rtr_blob))
    blob.extend(cli_hdr)

    # Assemble PE32+
    pe_hdr_off = 0x80
    opt_off = pe_hdr_off + 24
    sec_off = opt_off + 240
    img_size = 0x1000 + ((len(blob) + 0xFFF) & ~0xFFF)
    pe = bytearray(sec_raw + len(blob))
    pe[0:2] = b"MZ"
    struct.pack_into("<I", pe, 0x3C, pe_hdr_off)
    pe[pe_hdr_off:pe_hdr_off + 4] = b"PE\0\0"
    struct.pack_into("<HHIIIHH", pe, pe_hdr_off + 4, 0x8664, 1, 0, 0, 0, 240, 0x2022)
    struct.pack_into("<HBBIIII", pe, opt_off, 0x020B, 14, 0, len(blob), 0, 0, 0)
    struct.pack_into("<IQIIHHHHHHIIIIHHQQQQII", pe, opt_off + 20, sec_rva, 0x180000000, 0x1000, 0x200, 6, 0, 0, 0, 6, 0, 0, img_size, 0x400, 0, 3, 0, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    struct.pack_into("<II", pe, opt_off + 112 + 14 * 8, cli_rva, 72)
    pe[sec_off:sec_off + 8] = b".text\0\0\0"
    struct.pack_into("<IIIIIIHHI", pe, sec_off + 8, len(blob), sec_rva, len(blob), sec_raw, 0, 0, 0, 0, 0x60000020)
    pe[sec_raw:sec_raw + len(blob)] = blob

    out = tmp / "R2RDemo.dll"
    out.write_bytes(bytes(pe))
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m13-il2cpp-") as td:
        tmp = Path(td)
        il2cpp_c = tmp / "il2cpp.c"
        il2cpp_c.write_text(IL2CPP_C)

        # 1. Compile real ARM64 ELF libil2cpp.so
        so_path = tmp / "libil2cpp.so"
        run(
            [
                CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared",
                "-ffreestanding", "-fno-stack-protector", "-nostdlib",
                f"-fuse-ld={LD_LLD}", str(il2cpp_c), "-o", str(so_path),
            ],
            env=LLD_ENV,
        )

        # 2. Compile real Win64 PE GameAssembly.dll
        ga_obj = tmp / "ga.obj"
        ga_dll = tmp / "GameAssembly.dll"
        run([CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-stack-protector", "-c", str(il2cpp_c), "-o", str(ga_obj)])
        run([LLD_LINK, "/DLL", "/NOENTRY", "/NODEFAULTLIB", str(ga_obj), f"/OUT:{ga_dll}"], env=LLD_ENV)

        meta_v29 = tmp / "global-metadata-v29.dat"
        meta_v29.write_bytes(build_global_metadata(29))
        meta_v31 = tmp / "global-metadata-v31.dat"
        meta_v31.write_bytes(build_global_metadata(31))

        db_path = tmp / "il2cpp_m13.zeusdb"
        expected_score = (10 * 7) + (5 ^ 0x22)

        # Test ARM64 ELF libil2cpp.so + v29 metadata + .zeusdb parity
        with mcp([str(zeus), "--mcp", str(so_path)]) as (call, _):
            applied = call("zeus_managed", {"action": "apply_il2cpp", "path": str(meta_v29)})
            assert applied["methods_applied"] == 2, applied
            assert applied["classes_count"] >= 1, applied

            info = call("zeus_managed", {"action": "info"})
            assert info["il2cpp"][0]["version"] == 29, info
            assert info["il2cpp"][0]["string_literals_count"] >= 1, info

            ssa = call("zeus_decompile_ssa", {"location": "Game.Player.TakeDamage"})
            assert "Game.Player.TakeDamage" in ssa["signature"], ssa
            assert "amount" in ssa["signature"] or "this" in ssa["signature"], ssa

            emu = call("zeus_emulate", {"location": "Game.Player.GetScore", "registers": {"x0": "0xA", "x1": "0x5", "x2": "0"}})
            assert emu["unlifted_steps"] == 0 and int(emu["return_value"], 16) == expected_score, emu

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            ssa2 = call2("zeus_decompile_ssa", {"location": "Game.Player.TakeDamage"})
            assert ssa2["lines"] == ssa["lines"], ssa2
            emu2 = call2("zeus_emulate", {"location": "Game.Player.GetScore", "registers": {"x0": "0xA", "x1": "0x5", "x2": "0"}})
            assert int(emu2["return_value"], 16) == expected_score, emu2

        # Test Win64 PE GameAssembly.dll + v31 metadata
        with mcp([str(zeus), "--mcp", str(ga_dll)]) as (call_ga, _):
            applied_ga = call_ga("zeus_managed", {"action": "apply_il2cpp", "path": str(meta_v31)})
            assert applied_ga["methods_applied"] == 2, applied_ga
            emu_ga = call_ga("zeus_emulate", {"location": "Game.Player.GetScore", "registers": {"rcx": "0xA", "rdx": "0x5", "r8": "0"}})
            assert emu_ga["unlifted_steps"] == 0 and int(emu_ga["return_value"], 16) == expected_score, emu_ga

        # Test ReadyToRun PE
        r2r_pe = build_minimal_r2r_pe(tmp)
        with mcp([str(zeus), "--mcp", str(r2r_pe)]) as (call_r2r, _):
            r2r_info = call_r2r("zeus_managed", {"action": "info"})
            assert r2r_info["dotnet"][0]["r2r"] is not None, r2r_info
            assert len(r2r_info["dotnet"][0]["r2r"]["entrypoints"]) >= 1, r2r_info
            r2r_bridges = call_r2r("zeus_managed", {"action": "bridges", "kind": "R2RPrecompiled"})
            assert r2r_bridges["count"] >= 1, r2r_bridges
            ep_va = r2r_bridges["bridges"][0]["native_addr"]
            emu_r2r = call_r2r("zeus_emulate", {"location": ep_va, "registers": {"rcx": "0x4", "rdx": "0x3"}})
            assert emu_r2r["unlifted_steps"] == 0 and int(emu_r2r["return_value"], 16) == (4 * 9 + (3 ^ 0x15)), emu_r2r

    print(f"[PASS] M13 Unity IL2CPP (ARM64 + Win64, v29 & v31) + ReadyToRun verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
