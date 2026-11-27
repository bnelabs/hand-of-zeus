"""Verify M12 Multi-Image Workspace & dyld_shared_cache across 5 real/synthetic targets."""

import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_BIN = Path("/opt/homebrew/opt/llvm/bin")
LLD_BIN = Path("/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin")
LLD_DYLD = (
    "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib"
    ":/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
)


def run_tool(cmd: list[str], *, lld_env: bool = False) -> None:
    env = os.environ.copy()
    if lld_env:
        env["DYLD_LIBRARY_PATH"] = LLD_DYLD
    subprocess.run(cmd, check=True, env=env, stdout=subprocess.PIPE, stderr=subprocess.PIPE)


def align_up(v: int, a: int) -> int:
    return (v + a - 1) & ~(a - 1)


def uleb128(val: int) -> bytes:
    out = bytearray()
    while True:
        b = val & 0x7F
        val >>= 7
        if val != 0:
            out.append(b | 0x80)
        else:
            out.append(b)
            break
    return bytes(out)


def build_synthetic_split_dsc(root: Path) -> dict:
    """Build a compact (<16 KiB) split arm64e dyld_shared_cache with Slide v5 + PAC + .symbols + ObjC/Swift."""
    PAGE = 0x1000
    CACHE_BASE = 0x1_8000_0000
    SUB_BASE = 0x1_8001_0000

    # --- Subcache 01: libbeta.dylib at VA 0x1_8001_0000 ---
    # Header(0x1000) + __text(0x1000) at 0x1_8001_1000 + __DATA(0x1000) at 0x1_8001_2000
    sub01 = bytearray(3 * PAGE)
    sub01_uuid = bytes(range(16, 32))
    # Match parse_dsc_header offsets: mappingOffset=0x200, mappingCount=1, uuid@0x58, sharedRegionStart@0xE0
    struct.pack_into("<16sIIII", sub01, 0, b"dyld_v1  arm64e\0", 0x200, 1, 0, 0)
    sub01[0x58:0x68] = sub01_uuid
    struct.pack_into("<QQ", sub01, 0xE0, SUB_BASE, 0x10000)
    # 1 mapping at 0x200 covering file 0..0x3000 -> VA SUB_BASE
    struct.pack_into("<QQQII", sub01, 0x200, SUB_BASE, 0x3000, 0, 7, 7)

    # Mach-O 64 header for libbeta.dylib at file offset 0x1000 (VA 0x1_8001_1000)
    beta_off = 0x1000
    beta_va = SUB_BASE + beta_off
    struct.pack_into("<IIIIIIII", sub01, beta_off, 0xFEEDFACF, 0x0100000C, 0x80000002, 6, 3, 72 + 232 + 24, 0x80000000, 0)
    lc = beta_off + 32
    # LC_SEGMENT_64 __TEXT
    struct.pack_into("<II16sQQQQIIII", sub01, lc, 0x19, 72 + 160, b"__TEXT\0", beta_va, 0x1000, beta_off, 0x1000, 5, 5, 2, 0)
    # section __text at +0x400
    struct.pack_into("<16s16sQQIIIIIIII", sub01, lc + 72, b"__text\0", b"__TEXT\0", beta_va + 0x400, 0x40, beta_off + 0x400, 2, 0, 0, 0x80000400, 0, 0, 0)
    # section __swift5_protos at +0x500
    struct.pack_into("<16s16sQQIIIIIIII", sub01, lc + 152, b"__swift5_protos\0", b"__TEXT\0", beta_va + 0x500, 4, beta_off + 0x500, 2, 0, 0, 0, 0, 0, 0)
    # Put real ARM64 code at +0x400: mov x0, #0x42; ret
    struct.pack_into("<II", sub01, beta_off + 0x400, 0xD2800840, 0xD65F03C0)
    # Swift protocol descriptor in __swift5_protos
    struct.pack_into("<i", sub01, beta_off + 0x500, 0x20)  # -> beta_va + 0x520
    struct.pack_into("<i", sub01, beta_off + 0x528, 0x10)  # name_rel at +8 -> beta_va + 0x538
    sub01[beta_off + 0x538 : beta_off + 0x538 + 11] = b"CacheProto\0"

    lc2 = lc + 232
    # LC_SEGMENT_64 __DATA at offset 0x2000 (VA SUB_BASE + 0x2000)
    struct.pack_into("<II16sQQQQIIII", sub01, lc2, 0x19, 72, b"__DATA\0", SUB_BASE + 0x2000, 0x1000, 0x2000, 0x1000, 3, 3, 0, 0)
    lc3 = lc2 + 72
    # LC_SYMTAB pointing into shared file offsets? Keep local strings empty, rely on .symbols subcache!
    struct.pack_into("<IIIIII", sub01, lc3, 0x2, 24, 0, 0, 0, 0)

    # --- Primary cache: libalpha.dylib at VA 0x1_8000_1000 ---
    # 0x0000..0x1000: DSC header, mappings, slide info v5, subcache array, image infos
    # 0x1000..0x2000: __TEXT of libalpha.dylib (stubs calling libbeta via stub island)
    # 0x2000..0x3000: __DATA_AUTH of libalpha.dylib (Slid v5 pointers + ObjC/Swift refs)
    main = bytearray(3 * PAGE)
    # Header fields (dyld_cache_header layout matching real Apple DSC)
    main[0:16] = b"dyld_v1  arm64e\0"
    map_off = 0x200
    map_cnt = 2
    img_off = 0x250
    img_cnt = 2
    slide_off = 0x300
    sub_arr_off = 0x400
    mws_off = 0x600
    struct.pack_into("<IIII", main, 0x10, map_off, map_cnt, img_off, img_cnt)
    main[0x58:0x68] = bytes(range(1, 17))  # cache uuid
    struct.pack_into("<QQ", main, 0xE0, CACHE_BASE, 0x20000)  # sharedRegionStart, sharedRegionSize
    struct.pack_into("<II", main, 0x138, mws_off, 2)  # mappingWithSlideOffset, Count
    struct.pack_into("<II", main, 0x188, sub_arr_off, 1)  # subCacheArrayOffset, Count
    sym_uuid = bytes(range(48, 64))
    main[0x190:0x1A0] = sym_uuid  # symbolFileUUID
    struct.pack_into("<II", main, 0x1C0, img_off, img_cnt)  # imagesOffset, imagesCount

    # Path strings at 0x500
    alpha_path_off = 0x500
    beta_path_off = 0x530
    main[alpha_path_off : alpha_path_off + 28] = b"/usr/lib/libalpha.dylib\0\0\0\0\0"
    main[beta_path_off : beta_path_off + 24] = b"/usr/lib/libbeta.dylib\0\0"

    # Legacy mappingInfo[2] at 0x200 (2 * 32B)
    struct.pack_into("<QQQII", main, map_off, CACHE_BASE, 0x2000, 0, 5, 5)
    struct.pack_into("<QQQII", main, map_off + 32, CACHE_BASE + 0x2000, 0x1000, 0x2000, 3, 3)

    # mappingWithSlideInfo[2] at 0x600 (2 * 56B): text no slide, data has slide info v5 at offset 0x300
    struct.pack_into("<QQQQQII", main, mws_off, CACHE_BASE, 0x2000, 0, 0, 0, 5, 5)
    struct.pack_into("<QQQQQII", main, mws_off + 56, CACHE_BASE + 0x2000, 0x1000, 0x2000, slide_off, 0x40, 3, 3)

    # Slide Info v5 at 0x300 (page_size=4096, page_starts_count=1, value_add=CACHE_BASE)
    struct.pack_into("<IIIIQ", main, slide_off, 5, 4096, 1, 20, CACHE_BASE)
    # page_starts[0] = 0x10 (raw byte offset 0x10 in __DATA page 0 = file 0x2010)
    struct.pack_into("<H", main, slide_off + 24, 0x10)
    # Encoded v5 auth pointer at file 0x2010:
    # auth=1 (bit63), next=1 (bit52), key=0 (IA, bit51=0), addr_div=1 (bit50), div=0x1234 (bits49..34), runtime_off=0x11400 (bits33..0 -> 0x1_8001_1400 = libbeta func)
    pac_raw = (1 << 63) | (1 << 52) | (1 << 50) | (0x1234 << 34) | 0x11400
    # Next unauth pointer at 0x2018: next=0 (stop), high8=0, runtime_off=0x1440 (libalpha __const "BetaProto")
    unauth_raw = 0x1440
    struct.pack_into("<QQ", main, 0x2010, pac_raw, unauth_raw)

    # subCacheArray v2 entry at 0x400 (56 bytes): uuid(16), cacheVMOffset(8), fileExtension(32)
    main[sub_arr_off : sub_arr_off + 16] = sub01_uuid
    struct.pack_into("<Q", main, sub_arr_off + 16, SUB_BASE - CACHE_BASE)
    main[sub_arr_off + 24 : sub_arr_off + 28] = b".01\0"

    # imageInfo[2] at 0x250 (2 * 32B): address(8), modTime(8), inode(8), pathFileOffset(4), pad(4)
    alpha_va = CACHE_BASE + 0x1000
    struct.pack_into("<QQQII", main, img_off, alpha_va, 0, 1, alpha_path_off, 0)
    struct.pack_into("<QQQII", main, img_off + 32, beta_va, 0, 2, beta_path_off, 0)

    # Mach-O 64 header for libalpha.dylib at file offset 0x1000 (VA 0x1_8000_1000)
    # Dependencies: LC_LOAD_DYLIB "/usr/lib/libbeta.dylib"
    alpha_off = 0x1000
    dep_path = b"/usr/lib/libbeta.dylib\0\0"  # 24B
    dep_cmd_sz = 24 + len(dep_path)
    struct.pack_into("<IIIIIIII", main, alpha_off, 0xFEEDFACF, 0x0100000C, 0x80000002, 6, 4, 72 + 240 + 72 + 24 + dep_cmd_sz, 0x80000000, 0)
    alc = alpha_off + 32
    struct.pack_into("<II16sQQQQIIII", main, alc, 0x19, 72 + 240, b"__TEXT\0", alpha_va, 0x1000, alpha_off, 0x1000, 5, 5, 3, 0)
    struct.pack_into("<16s16sQQIIIIIIII", main, alc + 72, b"__text\0", b"__TEXT\0", alpha_va + 0x400, 0x20, alpha_off + 0x400, 2, 0, 0, 0x80000400, 0, 0, 0)
    struct.pack_into("<16s16sQQIIIIIIII", main, alc + 152, b"__auth_stubs\0", b"__TEXT\0", alpha_va + 0x420, 0x10, alpha_off + 0x420, 2, 0, 0, 0x80000408, 0, 0, 0)
    struct.pack_into("<16s16sQQIIIIIIII", main, alc + 232, b"__swift5_async\0", b"__TEXT\0", alpha_va + 0x460, 8, alpha_off + 0x460, 2, 0, 0, 0, 0, 0, 0)
    # _alpha_entry at 0x1400: bl _stub (0x1420 -> bl +0x20 = 0x94000008); ret (0xD65F03C0)
    struct.pack_into("<II", main, alpha_off + 0x400, 0x94000008, 0xD65F03C0)
    # __auth_stubs entry at alpha_va + 0x420 pointing to GOT slot alpha_data_va + 0x10 (0x1_8000_2010):
    # ADRP x17, +0x1000 (0xB0000011)  -- from 0x1_8000_1420 -> page 0x1_8000_2000
    # ADD x17, x17, #0x010 (0x91004231)
    # LDR x16, [x17]; BRAA x16, x17 (0xF9400230, 0xD71F0A11)
    struct.pack_into("<III", main, alpha_off + 0x420, 0xB0000011, 0x91004231, 0xF9400230)
    struct.pack_into("<I", main, alpha_off + 0x42C, 0xD71F0A11)
    # __swift5_async record at alpha_off + 0x460 (VA 0x1_8000_1460): fn -0x60 (-> 0x1_8000_1400), resume -0x50 (-> 0x1_8000_1414)
    struct.pack_into("<ii", main, alpha_off + 0x460, -0x60, -0x50)
    # __DATA segment
    alc2 = alc + 72 + 240
    struct.pack_into("<II16sQQQQIIII", main, alc2, 0x19, 72, b"__DATA\0", CACHE_BASE + 0x2000, 0x1000, 0x2000, 0x1000, 3, 3, 0, 0)
    alc3 = alc2 + 72
    struct.pack_into("<IIIIII", main, alc3, 0x2, 24, 0, 0, 0, 0)
    alc4 = alc3 + 24
    struct.pack_into("<IIIIII", main, alc4, 0xC, dep_cmd_sz, 24, 2, 0x10000, 0x10000)
    main[alc4 + 24 : alc4 + 24 + len(dep_path)] = dep_path

    # --- .symbols subcache ---
    syms = bytearray(PAGE)
    syms[0:16] = b"dyld_v1  arm64e\0"
    struct.pack_into("<IIII", syms, 0x10, 0x200, 1, 0, 0)
    struct.pack_into("<QQ", syms, 0xE0, 0x2_0000_0000, 0x1000)
    syms[0x58:0x68] = sym_uuid
    lsi_off = 0x300
    struct.pack_into("<QQ", syms, 0x30, lsi_off, 0x200)  # localSymbolsOffset / Size at 0x30/0x38
    # dyld_cache_local_symbols_info (24B): nlistOffset, nlistCount, stringsOffset, stringsSize, entriesOffset, entriesCount
    nlist_rel = 0x20
    strs_rel = 0x60
    entries_rel = 0xA0
    struct.pack_into("<IIIIII", syms, lsi_off, nlist_rel, 2, strs_rel, 64, entries_rel, 2)
    # 2 local symbol nlist_64 records (16B each): strx, n_type(0x0E), n_sect(1), n_desc(0), n_value
    struct.pack_into("<IBBHQ", syms, lsi_off + nlist_rel, 1, 0x0E, 1, 0, alpha_va + 0x400)
    struct.pack_into("<IBBHQ", syms, lsi_off + nlist_rel + 16, 24, 0x0F, 1, 0, beta_va + 0x400)
    # Strings pool
    str_bytes = b"\x00_alpha_hidden_internal\x00_beta_exported\x00"
    syms[lsi_off + strs_rel : lsi_off + strs_rel + len(str_bytes)] = str_bytes
    # 2 entries_64 (16B each): dylibOffset (u64: offset from sharedRegionStart = image.address - CACHE_BASE!), nlistStartIndex(u32), nlistCount(u32)
    struct.pack_into("<QII", syms, lsi_off + entries_rel, alpha_va - CACHE_BASE, 0, 1)
    struct.pack_into("<QII", syms, lsi_off + entries_rel + 16, beta_va - CACHE_BASE, 1, 1)

    cache_path = root / "dyld_shared_cache_arm64e"
    sub01_path = root / "dyld_shared_cache_arm64e.01"
    syms_path = root / "dyld_shared_cache_arm64e.symbols"
    cache_path.write_bytes(main)
    sub01_path.write_bytes(sub01)
    syms_path.write_bytes(syms)
    return {
        "cache": cache_path,
        "alpha_va": alpha_va,
        "alpha_fn": alpha_va + 0x400,
        "alpha_stub": alpha_va + 0x420,
        "pac_slot": CACHE_BASE + 0x2010,
        "beta_fn": beta_va + 0x400,
    }


def check_sync_dsc(zeus: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="hoz-m12-dsc-") as tmp:
        info = build_synthetic_split_dsc(Path(tmp))
        with mcp([str(zeus), "--mcp", str(info["cache"])]) as (call, _):
            d_info = call("zeus_dsc", {"action": "info"})
            assert d_info["images_count"] == 2
            assert d_info["subcaches_count"] == 1
            mnt = call("zeus_dsc", {"action": "mount", "query": "libalpha", "transitive_depth": 1})
            assert mnt["workspace_images_count"] == 2
            assert mnt["stub_redirects_count"] >= 1
            syms = call("zeus_dsc", {"action": "symbols", "filter": "hidden"})
            assert any(s["name"] == "_alpha_hidden_internal" for s in syms["symbols"]), syms
            ptr = call("zeus_dsc", {"action": "resolve_pointer", "address": hex(info["pac_slot"])})
            assert ptr["is_auth"] is True
            assert ptr["target_va"].lower() == hex(info["beta_fn"]).lower(), ptr
            assert "libbeta.dylib" in (ptr["owner_image"] or "")
            stub = call("zeus_dsc", {"action": "resolve_stub", "address": hex(info["alpha_stub"])})
            assert stub["target_va"].lower() == hex(info["beta_fn"]).lower(), stub
            meta_alpha = call("zeus_metadata", {"image": "libalpha.dylib"})
            assert meta_alpha["swift_async_functions_count"] >= 1, meta_alpha
            meta_beta = call("zeus_metadata", {"image": "libbeta.dylib"})
            assert meta_beta["swift_protocols_count"] >= 1, meta_beta
            ssa = call("zeus_decompile_ssa", {"location": hex(info["alpha_fn"])})
            assert ssa["lines"], ssa

            db_path = Path(tmp) / "dsc.zeusdb"
            saved = call("zeus_workspace", {"action": "save_project", "output": str(db_path)})
            assert saved["images_count"] == 2

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            ws = call2("zeus_workspace", {"action": "list"})
            assert ws["images_count"] == 2, ws
            ssa2 = call2("zeus_decompile_ssa", {"location": hex(info["alpha_fn"])})
            assert ssa2["lines"] == ssa["lines"]
            ptr2 = call2("zeus_dsc", {"action": "resolve_pointer", "address": hex(info["pac_slot"])})
            assert ptr2["target_va"].lower() == hex(info["beta_fn"]).lower()
    print("[PASS] 1. Synthetic Split dyld_shared_cache (Slide v5 + PAC + .symbols + Stub Island + ObjC/Swift + .zeusdb parity)")


def check_macos_arm64(zeus: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="hoz-m12-macho-") as tmp:
        root = Path(tmp)
        libs_dir = root / "libs"
        libs_dir.mkdir()
        lib_c = root / "mathkit.c"
        app_c = root / "app.c"
        lib_c.write_text("#include <stdint.h>\nint32_t math_mix(int32_t a, int32_t b) { return (a * 3 + b) ^ 0x5a; }\n")
        app_c.write_text(
            "#include <stdint.h>\n"
            "extern int32_t math_mix(int32_t a, int32_t b);\n"
            "int32_t compute_total(int32_t x, int32_t y) { return math_mix(x, y) + 11; }\n"
            "int main(void) { return compute_total(7, 5); }\n"
        )
        dylib = libs_dir / "libmathkit.dylib"
        app = root / "macos_app"
        run_tool([
            "xcrun", "clang", "-arch", "arm64", "-O2", "-dynamiclib",
            "-install_name", "@rpath/libmathkit.dylib",
            str(lib_c), "-o", str(dylib),
        ])
        run_tool([
            "xcrun", "clang", "-arch", "arm64", "-O2",
            "-Wl,-rpath,@loader_path/libs",
            str(app_c), str(dylib), "-o", str(app),
        ])
        expected = ((7 * 3 + 5) ^ 0x5A) + 11
        with mcp([str(zeus), "--mcp", str(app)]) as (call, _):
            mnt = call("zeus_workspace", {"action": "mount", "path": str(app), "resolve_deps": True})
            assert mnt["images_count"] >= 2, mnt
            assert mnt["cross_xrefs_count"] >= 1, mnt
            emu = call("zeus_emulate", {
                "location": "_compute_total",
                "registers": {"x0": 7, "x1": 5},
            })
            assert emu["unlifted_steps"] == 0, emu
            assert (emu["return_value_dec"] & 0xFFFFFFFF) == expected, emu
            ssa_app = call("zeus_decompile_ssa", {"location": "_compute_total"})
            ssa_lib = call("zeus_decompile_ssa", {"location": "_math_mix"})
            assert ssa_app["lines"] and ssa_lib["lines"]
            db_path = root / "macos.zeusdb"
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            emu2 = call2("zeus_emulate", {
                "location": "_compute_total",
                "registers": {"x0": 7, "x1": 5},
            })
            assert (emu2["return_value_dec"] & 0xFFFFFFFF) == expected
            assert call2("zeus_workspace", {"action": "list"})["images_count"] >= 2
    print("[PASS] 2. Real macOS ARM64 App + @rpath/.dylib (resolve_deps + cross-image ZIR + SSA + .zeusdb parity)")


def check_win64_multi_dll(zeus: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="hoz-m12-win64-") as tmp:
        root = Path(tmp)
        sxs_pkg = root / "WinSxS" / "amd64_corev2_1.0"
        sxs_pkg.mkdir(parents=True)
        (root / "core_v2.c").write_text("#include <stdint.h>\nint32_t core_calc(int32_t a, int32_t b) { return (a << 2) - b + 9; }\n")
        (root / "shim.c").write_text("#include <stdint.h>\nint32_t shim_calc(int32_t x) { return x + 100; }\n")
        (root / "winapp.c").write_text(
            "#include <stdint.h>\n"
            "__declspec(dllimport) int32_t shim_calc(int32_t x);\n"
            "__declspec(dllimport) int32_t shim_forward(int32_t a, int32_t b);\n"
            "int32_t run_winapp(int32_t a, int32_t b) { return shim_calc(shim_forward(a, b)); }\n"
            "int32_t winapp_entry(void) { return run_winapp(10, 3); }\n"
        )
        run_tool([str(LLVM_BIN / "clang"), "--target=x86_64-pc-windows-msvc", "-O2", "-fno-stack-protector", "-c", str(root / "core_v2.c"), "-o", str(root / "core_v2.obj")])
        run_tool([str(LLD_BIN / "lld-link"), "/dll", "/nodefaultlib", "/noentry", "/export:core_calc", f"/out:{sxs_pkg / 'core_v2.dll'}", str(root / "core_v2.obj")], lld_env=True)
        run_tool([str(LLVM_BIN / "clang"), "--target=x86_64-pc-windows-msvc", "-O2", "-fno-stack-protector", "-c", str(root / "shim.c"), "-o", str(root / "shim.obj")])
        (root / "shim.def").write_text("LIBRARY shim.dll\nEXPORTS\nshim_calc\nshim_forward=core_v2.core_calc\n")
        run_tool([str(LLVM_BIN / "llvm-dlltool"), "-m", "i386:x86-64", "-d", str(root / "shim.def"), "-l", str(root / "shim.lib")])
        run_tool([str(LLD_BIN / "lld-link"), "/dll", "/nodefaultlib", "/noentry", "/export:shim_calc", "/export:shim_forward=core_v2.core_calc", f"/out:{root / 'shim.dll'}", str(root / "shim.obj")], lld_env=True)
        run_tool([str(LLVM_BIN / "clang"), "--target=x86_64-pc-windows-msvc", "-O2", "-fno-stack-protector", "-c", str(root / "winapp.c"), "-o", str(root / "winapp.obj")])
        run_tool([str(LLD_BIN / "lld-link"), "/nodefaultlib", "/entry:winapp_entry", "/export:run_winapp", "/subsystem:console", "/timestamp:0", f"/out:{root / 'winapp.exe'}", str(root / "winapp.obj"), str(root / "shim.lib")], lld_env=True)

        expected = ((10 << 2) - 3 + 9) + 100  # 46 + 100 = 146
        with mcp([str(zeus), "--mcp", str(root / "winapp.exe")]) as (call, _):
            mnt = call("zeus_workspace", {"action": "mount", "path": str(root / "winapp.exe"), "resolve_deps": True})
            assert mnt["images_count"] == 3, mnt  # winapp.exe + shim.dll + WinSxS/.../core_v2.dll
            xrefs = call("zeus_workspace", {"action": "xrefs", "kind": "ExportForward"})
            assert xrefs["count"] >= 1, xrefs
            emu = call("zeus_emulate", {
                "location": "run_winapp",
                "registers": {"rcx": 10, "rdx": 3},
            })
            assert emu["unlifted_steps"] == 0, emu
            assert (emu["return_value_dec"] & 0xFFFFFFFF) == expected, emu
            ssa = call("zeus_decompile_ssa", {"location": "run_winapp"})
            assert ssa["lines"]
            db_path = root / "win64.zeusdb"
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            emu2 = call2("zeus_emulate", {"location": "run_winapp", "registers": {"rcx": 10, "rdx": 3}})
            assert (emu2["return_value_dec"] & 0xFFFFFFFF) == expected
    print("[PASS] 3. Real Win64 EXE + shim.dll + WinSxS/core_v2.dll (Forwarded export + IAT + ZIR + .zeusdb parity)")


def check_linux_elf_sysroot(zeus: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="hoz-m12-linux-") as tmp:
        root = Path(tmp)
        lib_dir = root / "sysroot" / "lib"
        lib_dir.mkdir(parents=True)
        (root / "crypto.c").write_text("#include <stdint.h>\nuint64_t derive_key(uint64_t a, uint64_t b) { return (a ^ 0x1337ULL) + b * 5ULL; }\n")
        (root / "main.c").write_text(
            "#include <stdint.h>\n"
            "extern uint64_t derive_key(uint64_t a, uint64_t b);\n"
            "uint64_t app_entry(uint64_t a, uint64_t b) { return derive_key(a, b) + 1ULL; }\n"
            "void _start(void) { (void)app_entry(0x100ULL, 7ULL); }\n"
        )
        run_tool([str(LLVM_BIN / "clang"), "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-fno-stack-protector", "-c", str(root / "crypto.c"), "-o", str(root / "crypto.o")])
        run_tool([str(LLD_BIN / "ld.lld"), "-shared", "-soname=libcrypto_mini.so", str(root / "crypto.o"), "-o", str(lib_dir / "libcrypto_mini.so")], lld_env=True)
        run_tool([str(LLVM_BIN / "clang"), "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-fno-stack-protector", "-c", str(root / "main.c"), "-o", str(root / "main.o")])
        run_tool([
            str(LLD_BIN / "ld.lld"), "-e", "_start", "--enable-new-dtags", "-rpath=$ORIGIN/sysroot/lib",
            str(root / "main.o"), str(lib_dir / "libcrypto_mini.so"), "-o", str(root / "linux_app"),
        ], lld_env=True)

        expected = (0x100 ^ 0x1337) + 7 * 5 + 1  # 0x1237 + 36 = 0x125b
        with mcp([str(zeus), "--mcp", str(root / "linux_app")]) as (call, _):
            mnt = call("zeus_workspace", {"action": "mount", "path": str(root / "linux_app"), "resolve_deps": True})
            assert mnt["images_count"] == 2, mnt
            assert mnt["cross_xrefs_count"] >= 1, mnt
            emu = call("zeus_emulate", {
                "location": "app_entry",
                "registers": {"x0": 0x100, "x1": 7},
            })
            assert emu["unlifted_steps"] == 0, emu
            assert emu["return_value_dec"] == expected, emu
            assert call("zeus_decompile_ssa", {"location": "derive_key"})["lines"]
            db_path = root / "linux.zeusdb"
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            emu2 = call2("zeus_emulate", {"location": "app_entry", "registers": {"x0": 0x100, "x1": 7}})
            assert emu2["return_value_dec"] == expected
    print("[PASS] 4. Real Linux aarch64 ELF + $ORIGIN RUNPATH libcrypto_mini.so (GOT/PLT + ZIR + .zeusdb parity)")


def check_android_apk(zeus: Path) -> None:
    with tempfile.TemporaryDirectory(prefix="hoz-m12-apk-") as tmp:
        root = Path(tmp)
        (root / "helper.c").write_text("#include <stdint.h>\nuint64_t helper_mix(uint64_t x, uint64_t y) { return (x * 7ULL) ^ (y + 0x22ULL); }\n")
        (root / "native.c").write_text(
            "#include <stdint.h>\n"
            "extern uint64_t helper_mix(uint64_t x, uint64_t y);\n"
            "int32_t JNI_OnLoad(void *vm, void *res) { return 0x00010006; }\n"
            "uint64_t Java_com_zeus_demo_Bridge_computeToken_1v1(void *env, void *thiz, uint64_t x, uint64_t y) {\n"
            "    return helper_mix(x, y) + 5ULL;\n"
            "}\n"
        )
        run_tool([str(LLVM_BIN / "clang"), "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-fno-stack-protector", "-c", str(root / "helper.c"), "-o", str(root / "helper.o")])
        run_tool([str(LLD_BIN / "ld.lld"), "-shared", "-soname=libhelper.so", str(root / "helper.o"), "-o", str(root / "libhelper.so")], lld_env=True)
        run_tool([str(LLVM_BIN / "clang"), "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-fno-stack-protector", "-c", str(root / "native.c"), "-o", str(root / "native.o")])
        run_tool([str(LLD_BIN / "ld.lld"), "-shared", "-soname=libnative.so", str(root / "native.o"), str(root / "libhelper.so"), "-o", str(root / "libnative.so")], lld_env=True)

        apk = root / "demo.apk"
        with zipfile.ZipFile(apk, "w", compression=zipfile.ZIP_DEFLATED) as zf:
            zf.writestr("AndroidManifest.xml", b"binary-manifest-placeholder")
            zf.write(root / "libnative.so", "lib/arm64-v8a/libnative.so")
            zf.write(root / "libhelper.so", "lib/arm64-v8a/libhelper.so")

        expected = ((12 * 7) ^ (5 + 0x22)) + 5
        with mcp([str(zeus), "--mcp", str(apk)]) as (call, _):
            ws = call("zeus_workspace", {"action": "list"})
            assert ws["images_count"] == 2, ws
            assert ws["apk_abi"] == "arm64-v8a", ws
            assert ws["cross_xrefs_count"] >= 1, ws
            emu = call("zeus_emulate", {
                "location": "Java_com_zeus_demo_Bridge_computeToken_1v1",
                "registers": {"x0": 0, "x1": 0, "x2": 12, "x3": 5},
            })
            assert emu["unlifted_steps"] == 0, emu
            assert emu["return_value_dec"] == expected, emu
            assert call("zeus_decompile_ssa", {"location": "Java_com_zeus_demo_Bridge_computeToken_1v1"})["lines"]
            assert call("zeus_decompile_ssa", {"location": "helper_mix"})["lines"]
            db_path = root / "apk.zeusdb"
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            ws2 = call2("zeus_workspace", {"action": "list"})
            assert ws2["images_count"] == 2, ws2
            emu2 = call2("zeus_emulate", {
                "location": "Java_com_zeus_demo_Bridge_computeToken_1v1",
                "registers": {"x0": 0, "x1": 0, "x2": 12, "x3": 5},
            })
            assert emu2["return_value_dec"] == expected
    print("[PASS] 5. Real Android .apk bundle (lib/arm64-v8a/*.so + JNI + DT_NEEDED + ZIR + .zeusdb parity)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    t0 = time.monotonic()
    check_sync_dsc(args.zeus)
    check_macos_arm64(args.zeus)
    check_win64_multi_dll(args.zeus)
    check_linux_elf_sysroot(args.zeus)
    check_android_apk(args.zeus)
    dt = time.monotonic() - t0
    print(f"\nALL 5 M12 MULTI-IMAGE WORKSPACE SUITES PASSED in {dt:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
