"""Verify M12.5 hard real-toolchain cases:
1. Obfuscated Android ARM64 APK (XOR-encrypted RegisterNatives in JNI_OnLoad -> hidden static func)
2. Real macOS Mach-O Umbrella LC_REEXPORT_DYLIB (app -> libUmbrella.dylib -> libLeaf.dylib, 3-arg SSA arity)
3. Real Linux aarch64 ELF GNU IFUNC (R_AARCH64_IRELATIVE) + Weak symbol overridden by Strong symbol
4. Real Win64 PE API-Set forwarding (api-ms-win-crt-math-l1-1-0.dll -> ucrtbase.dll in WinSxS sysroot)
"""

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLVM_DLLTOOL = "/opt/homebrew/opt/llvm/bin/llvm-dlltool"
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


def test_obfuscated_android_apk(zeus: Path, tmp: Path) -> None:
    cls_bytes = b"com/example/Vault"
    mth_bytes = b"decrypt"
    enc_cls = ", ".join(hex(b ^ 0x37) for b in cls_bytes)
    enc_mth = ", ".join(hex(b ^ 0x42) for b in mth_bytes)
    src = tmp / "libvault.c"
    src.write_text(f"""
#include <stdint.h>
typedef void *jclass;
typedef struct {{ const char *name; const char *signature; void *fnPtr; }} JNINativeMethod;

__attribute__((noinline))
static uint64_t secret_decrypt(void *env, void *thiz, uint64_t x) {{
    (void)env; (void)thiz;
    return (x ^ 0x5A5A5A5A5A5A5A5AULL) + 0x1337ULL;
}}

__attribute__((visibility("default")))
int JNI_OnLoad(void **vm, void *reserved) {{
    (void)reserved;
    void **env = 0;
    typedef int (*GetEnvFn)(void **, void **, int);
    ((GetEnvFn)((void **)*vm)[6])(vm, (void **)&env, 0x00010006);

    static const uint8_t enc_cls[] = {{ {enc_cls} }};
    static const uint8_t enc_mth[] = {{ {enc_mth} }};
    char cls[32];
    char mth[16];
    for (int i = 0; i < {len(cls_bytes)}; ++i) cls[i] = (char)(enc_cls[i] ^ 0x37);
    cls[{len(cls_bytes)}] = 0;
    for (int i = 0; i < {len(mth_bytes)}; ++i) mth[i] = (char)(enc_mth[i] ^ 0x42);
    mth[{len(mth_bytes)}] = 0;

    typedef jclass (*FindClassFn)(void **, const char *);
    typedef int (*RegFn)(void **, jclass, const JNINativeMethod *, int);
    jclass clazz = ((FindClassFn)((void **)*env)[6])(env, cls);
    JNINativeMethod methods[1];
    methods[0].name = mth;
    methods[0].signature = "(J)J";
    methods[0].fnPtr = (void *)&secret_decrypt;
    ((RegFn)((void **)*env)[215])(env, clazz, methods, 1);
    return 0x00010006;
}}
""")
    so_path = tmp / "libvault.so"
    run(
        [
            CLANG,
            "--target=aarch64-linux-gnu",
            "-O2",
            "-fPIC",
            "-shared",
            "-ffreestanding",
            "-fno-stack-protector",
            "-nostdlib",
            f"-fuse-ld={LD_LLD}",
            "-Wl,-s",
            str(src),
            "-o",
            str(so_path),
        ],
        env=LLD_ENV,
    )
    apk_path = tmp / "vault.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.write(so_path, "lib/arm64-v8a/libvault.so")

    expected = ((0x12345 ^ 0x5A5A5A5A5A5A5A5A) + 0x1337) & 0xFFFFFFFFFFFFFFFF
    db_path = tmp / "vault.zeusdb"
    with mcp([str(zeus), "--mcp", str(apk_path)]) as (call, _):
        rec = call("zeus_workspace", {"action": "recover_jni"})
        assert rec["recovered_count"] >= 1, rec
        assert any(m["method_name"] == "decrypt" and "Vault" in m["class_name"] for m in rec["methods"]), rec

        emu = call(
            "zeus_emulate",
            {
                "location": "Java_com_example_Vault_decrypt",
                "registers": {"x0": "0x0", "x1": "0x0", "x2": "0x12345"},
            },
        )
        assert emu["unlifted_steps"] == 0, emu
        assert int(emu["return_value"], 16) == expected, emu

        ssa = call("zeus_decompile_ssa", {"location": "Java_com_example_Vault_decrypt"})
        assert ssa["lines"], ssa
        saved = call("zeus_workspace", {"action": "save_project", "output": str(db_path)})
        assert saved["images_count"] >= 1, saved

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        emu2 = call2(
            "zeus_emulate",
            {
                "location": "Java_com_example_Vault_decrypt",
                "registers": {"x0": "0x0", "x1": "0x0", "x2": "0x12345"},
            },
        )
        assert int(emu2["return_value"], 16) == expected, emu2
        ssa2 = call2("zeus_decompile_ssa", {"location": "Java_com_example_Vault_decrypt"})
        assert ssa2["lines"] == ssa["lines"]
    print(f"[PASS] Case 1 Obfuscated Android APK XOR RegisterNatives -> 0x{expected:x} (direct + .zeusdb parity)")


def test_macho_umbrella_reexport_and_arity(zeus: Path, tmp: Path) -> None:
    mdir = tmp / "macho_umbrella"
    mdir.mkdir()
    (mdir / "leaf.c").write_text("""
#include <stdint.h>
__attribute__((noinline))
uint64_t leaf_mix(uint64_t a, uint64_t b, uint64_t c) {
    return (a * 3ULL) + (b * 5ULL) + (c ^ 0x11ULL);
}
""")
    (mdir / "umbrella.c").write_text("""
#include <stdint.h>
uint64_t umbrella_ping(uint64_t x) { return x + 1ULL; }
""")
    (mdir / "app.c").write_text("""
#include <stdint.h>
extern uint64_t leaf_mix(uint64_t a, uint64_t b, uint64_t c);
__attribute__((noinline))
uint64_t call_leaf(uint64_t x) {
    return leaf_mix(x + 1ULL, x + 2ULL, x + 3ULL) + 9ULL;
}
int main(void) { return (int)call_leaf(10ULL); }
""")
    leaf_dylib = mdir / "libLeaf.dylib"
    umbrella_dylib = mdir / "libUmbrella.dylib"
    app_bin = mdir / "app"
    run([
        "xcrun", "clang", "-arch", "arm64", "-O2", "-dynamiclib",
        str(mdir / "leaf.c"), "-install_name", "@rpath/libLeaf.dylib", "-o", str(leaf_dylib),
    ])
    run([
        "xcrun", "clang", "-arch", "arm64", "-O2", "-dynamiclib",
        str(mdir / "umbrella.c"), "-install_name", "@rpath/libUmbrella.dylib",
        f"-Wl,-reexport_library,{leaf_dylib}", "-o", str(umbrella_dylib),
    ])
    run([
        "xcrun", "clang", "-arch", "arm64", "-O2",
        str(mdir / "app.c"), f"-L{mdir}", "-lUmbrella", "-Wl,-rpath,@executable_path",
        "-o", str(app_bin),
    ])

    expected = (11 * 3 + 12 * 5 + (13 ^ 0x11)) + 9  # 130
    db_path = tmp / "macho_umbrella.zeusdb"
    with mcp([str(zeus), "--mcp", str(app_bin)]) as (call, _):
        mnt = call(
            "zeus_workspace",
            {
                "action": "mount",
                "path": str(umbrella_dylib),
                "resolve_deps": True,
                "search_dirs": [str(mdir)],
            },
        )
        assert mnt["images_count"] >= 3, mnt
        xrefs = call("zeus_workspace", {"action": "xrefs"})
        assert any(
            x["kind"] in ("ExportForward", "StubCall")
            and x["to_image"] == "libLeaf.dylib"
            and "leaf_mix" in (x.get("symbol") or "")
            for x in xrefs["xrefs"]
        ), xrefs

        emu = call("zeus_emulate", {"location": "_call_leaf", "registers": {"x0": "0xA"}})
        assert emu["unlifted_steps"] == 0, emu
        assert int(emu["return_value"], 16) == expected, emu

        ssa = call("zeus_decompile_ssa", {"location": "_call_leaf"})
        ssa_text = "\n".join(l["text"] for l in ssa["lines"])
        call_lines = [l["text"] for l in ssa["lines"] if "leaf_mix(" in l["text"]]
        assert call_lines, f"Expected leaf_mix call in SSA:\n{ssa_text}"
        args_inner = re.search(r"leaf_mix\(([^)]*)\)", call_lines[0])
        assert args_inner and len([a for a in args_inner.group(1).split(",") if a.strip()]) == 3, call_lines

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        emu2 = call2("zeus_emulate", {"location": "_call_leaf", "registers": {"x0": "0xA"}})
        assert int(emu2["return_value"], 16) == expected, emu2
        ssa2 = call2("zeus_decompile_ssa", {"location": "_call_leaf"})
        assert ssa2["lines"] == ssa["lines"]
    print(f"[PASS] Case 2 Mach-O LC_REEXPORT_DYLIB transitive mount + 3-arg SSA arity + ZIR -> {expected} (direct + .zeusdb parity)")


def test_elf_ifunc_and_weak_override(zeus: Path, tmp: Path) -> None:
    edir = tmp / "elf_ifunc"
    edir.mkdir()
    (edir / "weak.c").write_text("""
#include <stdint.h>
__attribute__((weak)) uint64_t ext_scale(uint64_t x) { return x * 2ULL; }
""")
    (edir / "strong.c").write_text("""
#include <stdint.h>
uint64_t ext_scale(uint64_t x) { return x * 10ULL; }
""")
    (edir / "main.c").write_text("""
#include <stdint.h>
extern uint64_t ext_scale(uint64_t x);
static uint64_t impl_fast(uint64_t x) { return x * 4ULL + 3ULL; }
static uint64_t impl_alt(uint64_t x) { return x + 1ULL; }
static void *resolve_op(uint64_t hwcap) {
    return (hwcap & 1ULL) ? (void *)&impl_alt : (void *)&impl_fast;
}
uint64_t dispatch_op(uint64_t x) __attribute__((ifunc("resolve_op")));
uint64_t run_all(uint64_t a) { return ext_scale(a) + dispatch_op(a + 1ULL); }
""")
    weak_so = edir / "libmath_weak.so"
    strong_so = edir / "libmath_strong.so"
    main_so = edir / "libmain.so"
    common = [
        CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared",
        "-ffreestanding", "-fno-stack-protector", "-nostdlib",
        f"-fuse-ld={LD_LLD}", "-Wl,--allow-shlib-undefined",
    ]
    run(common + [str(edir / "weak.c"), "-o", str(weak_so)], env=LLD_ENV)
    run(common + [str(edir / "strong.c"), "-o", str(strong_so)], env=LLD_ENV)
    run(common + [str(edir / "main.c"), "-o", str(main_so)], env=LLD_ENV)

    expected = 7 * 10 + ((7 + 1) * 4 + 3)  # 105
    db_path = tmp / "elf_ifunc.zeusdb"
    with mcp([str(zeus), "--mcp", str(main_so)]) as (call, _):
        # Mount WEAK first, STRONG second to prove strong overrides weak regardless of mount order
        call("zeus_workspace", {"action": "mount", "path": str(weak_so)})
        call("zeus_workspace", {"action": "mount", "path": str(strong_so)})

        emu = call("zeus_emulate", {"location": "run_all", "registers": {"x0": "0x7"}})
        assert emu["unlifted_steps"] == 0, emu
        assert int(emu["return_value"], 16) == expected, emu
        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        emu2 = call2("zeus_emulate", {"location": "run_all", "registers": {"x0": "0x7"}})
        assert int(emu2["return_value"], 16) == expected, emu2
    print(f"[PASS] Case 3 ELF GNU IFUNC (R_AARCH64_IRELATIVE) + weak override -> {expected} (direct + .zeusdb parity)")


def test_win64_apiset_forwarding(zeus: Path, tmp: Path) -> None:
    wdir = tmp / "win64_apiset"
    sysroot = wdir / "winsxs_sysroot"
    sysroot.mkdir(parents=True)
    (wdir / "ucrtbase.c").write_text("""
#include <stdint.h>
__declspec(dllexport) uint64_t crt_mix(uint64_t a, uint64_t b) {
    return (a << 3) ^ (b + 0x2AULL);
}
""")
    (wdir / "api.def").write_text(
        "LIBRARY api-ms-win-crt-math-l1-1-0.dll\nEXPORTS\n    crt_mix\n"
    )
    (wdir / "client.c").write_text("""
#include <stdint.h>
__declspec(dllimport) uint64_t crt_mix(uint64_t a, uint64_t b);
uint64_t entry_win(uint64_t x) { return crt_mix(x, 5ULL) + 1ULL; }
""")
    run([
        CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-c", str(wdir / "ucrtbase.c"), "-o", str(wdir / "ucrtbase.obj"),
    ])
    run([
        LLD_LINK, "/DLL", "/NOENTRY", "/EXPORT:crt_mix",
        str(wdir / "ucrtbase.obj"), f"/OUT:{sysroot / 'ucrtbase.dll'}",
    ], env=LLD_ENV)
    run([
        LLVM_DLLTOOL, "-m", "i386:x86-64", "-d", str(wdir / "api.def"), "-l", str(wdir / "api.lib"),
    ])
    run([
        CLANG, "--target=x86_64-pc-windows-msvc", "-O2", "-ffreestanding", "-fno-stack-protector",
        "-c", str(wdir / "client.c"), "-o", str(wdir / "client.obj"),
    ])
    client_exe = wdir / "client.exe"
    run([
        LLD_LINK, "/ENTRY:entry_win", "/SUBSYSTEM:CONSOLE",
        str(wdir / "client.obj"), str(wdir / "api.lib"), f"/OUT:{client_exe}",
    ], env=LLD_ENV)

    expected = ((9 << 3) ^ (5 + 0x2A)) + 1  # (72 ^ 47) + 1 = 103 + 1 = 104
    db_path = tmp / "win64_apiset.zeusdb"
    with mcp([str(zeus), "--mcp", str(client_exe)]) as (call, _):
        mnt = call(
            "zeus_workspace",
            {
                "action": "mount",
                "path": str(client_exe),
                "resolve_deps": True,
                "search_dirs": [str(sysroot)],
            },
        )
        assert mnt["images_count"] >= 2, mnt
        xrefs = call("zeus_workspace", {"action": "xrefs", "kind": "ExportForward"})
        assert any("crt_mix" in (x.get("symbol") or "") for x in xrefs["xrefs"]), xrefs

        fns = call("zeus_list", {"kind": "functions", "page": {"limit": 10}})
        entry_loc = fns["items"][0]["name"]
        emu = call("zeus_emulate", {"location": entry_loc, "registers": {"rcx": "0x9"}})
        assert emu["unlifted_steps"] == 0, emu
        assert int(emu["return_value"], 16) == expected, emu
        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        emu2 = call2("zeus_emulate", {"location": entry_loc, "registers": {"rcx": "0x9"}})
        assert int(emu2["return_value"], 16) == expected, emu2
    print(f"[PASS] Case 4 Win64 API-Set forwarding (api-ms-win-crt-math-l1-1-0 -> ucrtbase.dll) -> {expected} (direct + .zeusdb parity)")


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="hoz-m12-hard-") as tmp_str:
        tmp = Path(tmp_str)
        t0 = time.monotonic()
        test_obfuscated_android_apk(args.zeus, tmp)
        test_macho_umbrella_reexport_and_arity(args.zeus, tmp)
        test_elf_ifunc_and_weak_override(args.zeus, tmp)
        test_win64_apiset_forwarding(args.zeus, tmp)
        print(f"ALL 4 M12.5 HARD CASES PASSED in {time.monotonic() - t0:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
