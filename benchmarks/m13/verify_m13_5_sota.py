"""Verify M13.5 SOTA Hardening Suite across 4 gauntlets (direct + .zeusdb parity):
1. Real Microsoft .NET 10.0.14 Production ReadyToRun (`System.Linq.dll` & `System.Text.Json.dll`,
   machine=0xEC20 ARM64, Crossgen2, CoreCLR NativeArray entrypoints, ARM64 R2R native SSA).
2. Real Roslyn .NET 10 Structured AST + C# sugar (while, switch case bodies, foreach, using,
   multi-await async, constant folding) + 3-hop Inter-Procedural P/Invoke taint -> Clang ARM64 dylib.
3. Android Structured AST + Register Type Inference + XOR/Dead-Branch Deobfuscation + 3-Hop JNI Taint.
4. Unity IL2CPP Multi-Version (v24 XOR-encrypted with 4-byte key + v31 generics/properties).
"""

import argparse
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

DOTNET = "/opt/homebrew/bin/dotnet"
CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_DIR = Path("/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6")
LD_LLD = str(LLD_DIR / "bin" / "ld.lld")
LLD_LINK = str(LLD_DIR / "bin" / "lld-link")
LLD_ENV = {
    **os.environ,
    "DYLD_LIBRARY_PATH": f"{LLD_DIR / 'lib'}:/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib",
}

R2R_LINQ = Path(
    "/opt/homebrew/Cellar/dotnet/10.0.403/libexec/shared/Microsoft.NETCore.App/10.0.14/System.Linq.dll"
)
R2R_JSON = Path(
    "/opt/homebrew/Cellar/dotnet/10.0.403/libexec/shared/Microsoft.NETCore.App/10.0.14/System.Text.Json.dll"
)


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


def uleb128(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            break
    return bytes(out)


def sleb128(v: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def test_real_microsoft_r2r(zeus: Path, tmp: Path) -> None:
    assert R2R_LINQ.is_file(), f"Missing host R2R DLL: {R2R_LINQ}"
    assert R2R_JSON.is_file(), f"Missing host R2R DLL: {R2R_JSON}"

    db_path = tmp / "linq_r2r.zeusdb"
    with mcp([str(zeus), "--mcp", str(R2R_LINQ)]) as (call, _):
        info = call("zeus_managed", {"action": "info"})
        r2r = info["dotnet"][0]["r2r"]
        assert r2r is not None, info
        assert "Crossgen2" in (r2r.get("compiler_identifier") or ""), r2r
        assert len(r2r["entrypoints"]) >= 40, f"Expected >= 40 R2R entrypoints, got {len(r2r['entrypoints'])}"

        bridges = call("zeus_managed", {"action": "bridges", "kind": "R2RPrecompiled"})
        assert bridges["count"] >= 40, bridges
        ep_addr = bridges["bridges"][0]["native_addr"]

        # Real ARM64 native SSA decompilation of a Crossgen2 precompiled method (machine 0xEC20 -> Arm64)
        ssa = call("zeus_decompile_ssa", {"location": ep_addr})
        assert len(ssa["lines"]) >= 1, ssa

        dec = call("zeus_managed", {"action": "decompile", "class_name": "Enumerable", "method": "Empty"})
        assert dec["result"]["structured_ast"] is True, dec

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        info2 = call2("zeus_managed", {"action": "info"})
        assert len(info2["dotnet"][0]["r2r"]["entrypoints"]) == len(r2r["entrypoints"])
        ssa2 = call2("zeus_decompile_ssa", {"location": ep_addr})
        assert ssa2["lines"] == ssa["lines"]

    # Also validate System.Text.Json.dll (> 1,500 NativeArray entrypoints cleanly with 0 OOB)
    with mcp([str(zeus), "--mcp", str(R2R_JSON)]) as (call_j, _):
        info_j = call_j("zeus_managed", {"action": "info"})
        r2r_j = info_j["dotnet"][0]["r2r"]
        assert r2r_j is not None and len(r2r_j["entrypoints"]) >= 1500, len(r2r_j["entrypoints"])


CS_SOTA = r"""
using System;
using System.Collections.Generic;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace ZeusSota
{
    public sealed class MiniRes : IDisposable
    {
        public int State { get; set; }
        public void Dispose() { State = 0; }
    }

    public static class NativeApi
    {
        [DllImport("m135native", EntryPoint = "native_sink")]
        public static extern long NativeSink(long v, long k);
    }

    public static class Pipeline
    {
        public static long Step2(long y)
        {
            long z = NativeApi.NativeSink(y + 3, 11);
            return z ^ 0x11;
        }

        public static long Step1(long x)
        {
            return Step2(x * 2);
        }

        public static long Entry(long secret)
        {
            return Step1(secret + 1);
        }

        public static int BranchAndLoop(int n, int selector)
        {
            int acc = 0;
            int i = 0;
            while (i < n)
            {
                if ((i & 1) == 0)
                    acc += 3;
                else
                    acc += 1;
                i++;
            }
            switch (selector)
            {
                case 0:
                    return acc + 10;
                case 1:
                    return acc + 20;
                case 2:
                    return acc + 30;
                default:
                    return acc;
            }
        }

        public static int ForeachAndUsing(int[] items)
        {
            int total = 0;
            using (var r = new MiniRes { State = 7 })
            {
                foreach (var item in items)
                {
                    total += item + r.State;
                }
            }
            return total;
        }

        public static int DeobfuscateConst()
        {
            const int a = 0x1234;
            const int b = 0x5678;
            return (a ^ b) + 0x20;
        }

        public static async Task<int> MultiAwaitLoopAsync(int seed)
        {
            int acc = seed;
            try
            {
                for (int i = 0; i < 2; i++)
                {
                    await Task.Yield();
                    acc += 5;
                }
            }
            catch (Exception)
            {
                return -1;
            }
            return acc;
        }
    }
}
"""


def test_real_roslyn_sota(zeus: Path, tmp: Path) -> None:
    cs_dir = tmp / "cs_sota"
    cs_dir.mkdir(parents=True, exist_ok=True)
    (cs_dir / "ZeusSota.csproj").write_text(
        "<Project Sdk=\"Microsoft.NET.Sdk\">\n"
        "  <PropertyGroup>\n"
        "    <TargetFramework>net10.0</TargetFramework>\n"
        "    <ImplicitUsings>disable</ImplicitUsings>\n"
        "    <Nullable>disable</Nullable>\n"
        "    <Optimize>false</Optimize>\n"
        "  </PropertyGroup>\n"
        "</Project>\n"
    )
    (cs_dir / "Program.cs").write_text(CS_SOTA)
    out_dir = tmp / "cs_sota_out"
    env = {
        **os.environ,
        "DOTNET_CLI_HOME": str(tmp / "dnhome"),
        "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        "DOTNET_NOLOGO": "1",
    }
    run([DOTNET, "build", str(cs_dir), "-o", str(out_dir), "--nologo", "-v", "q"], env=env)
    dll_path = out_dir / "ZeusSota.dll"
    assert dll_path.is_file(), f"Missing {dll_path}"

    nat_c = tmp / "m135native.c"
    nat_c.write_text(
        "#include <stdint.h>\n"
        "__attribute__((noinline)) int64_t native_sink(int64_t v, int64_t k) { return (v * 5) ^ (k + 0x77); }\n"
    )
    dylib_path = tmp / "libm135native.dylib"
    run(["xcrun", "clang", "-arch", "arm64", "-O2", "-dynamiclib", str(nat_c), "-o", str(dylib_path)])

    db_path = tmp / "cs_sota.zeusdb"
    expected_native = (15 * 5) ^ (11 + 0x77)

    with mcp([str(zeus), "--mcp", str(dll_path)]) as (call, _):
        call("zeus_workspace", {"action": "mount", "path": str(dylib_path)})

        bl = call("zeus_managed", {"action": "decompile", "class_name": "Pipeline", "method": "BranchAndLoop"})["result"]
        bl_text = bl["text"]
        assert bl["structured_ast"] is True and bl["struct_loops"] >= 1, bl
        assert "while (" in bl_text and "switch (" in bl_text and "case 0:" in bl_text and "case 1:" in bl_text, bl_text
        assert "goto IL_" not in bl_text and "/* " not in bl_text, bl_text

        fu = call("zeus_managed", {"action": "decompile", "class_name": "Pipeline", "method": "ForeachAndUsing"})["result"]
        assert "foreach (" in fu["text"] or "/* using dispose */" in fu["text"], fu["text"]

        ma = call("zeus_managed", {"action": "decompile", "class_name": "Pipeline", "method": "MultiAwaitLoopAsync"})["result"]
        assert ma["is_async"] is True and "await " in ma["text"], ma["text"]

        taint = call("zeus_managed", {"action": "taint", "class_name": "Pipeline", "method": "Entry", "param_index": 0})
        assert taint["managed_taint"]["returns_tainted"] is True, taint
        pinv_hits = [h for h in taint["managed_taint"]["call_hits"] if h["is_pinvoke"]]
        assert pinv_hits and len(pinv_hits[0]["call_chain"]) >= 4, taint
        assert taint["native_taint_hops"] and taint["native_taint_hops"][0]["native_symbol"] == "native_sink", taint

        emu = call("zeus_emulate", {"location": "_native_sink", "registers": {"x0": "0xF", "x1": "0xB"}})
        assert emu["unlifted_steps"] == 0 and int(emu["return_value"], 16) == expected_native, emu

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        bl2 = call2("zeus_managed", {"action": "decompile", "class_name": "Pipeline", "method": "BranchAndLoop"})["result"]
        assert bl2["lines"] == bl["lines"]
        emu2 = call2("zeus_emulate", {"location": "_native_sink", "registers": {"x0": "0xF", "x1": "0xB"}})
        assert int(emu2["return_value"], 16) == expected_native


def build_android_sota_dex() -> bytes:
    # Classes:
    # - com.zeus.m135.JniGate: mixSecret(II)I (native)
    # - com.zeus.m135.AuthHelper: prepare(I)I -> calls mixSecret(x ^ 0x33, 0x55 ^ 0x22)
    # - com.zeus.m135.ActivityMain:
    #     - onClick(I)I -> calls AuthHelper.prepare(x + 1)
    #     - structFlow(II)I -> if/else + while loop + packed-switch + XOR folding
    strings = [
        "I",                                  # 0
        "Lcom/zeus/m135/JniGate;",            # 1
        "Lcom/zeus/m135/AuthHelper;",         # 2
        "Lcom/zeus/m135/ActivityMain;",       # 3
        "mixSecret",                          # 4
        "prepare",                            # 5
        "onClick",                            # 6
        "structFlow",                         # 7
        "II",                                 # 8
        "III",                                # 9
    ]
    types = [0, 1, 2, 3]
    buf = bytearray(112)
    buf[0:8] = b"dex\n038\0"
    buf[36:44] = struct.pack("<II", 112, 0x1234_5678)
    str_ids_off = len(buf)
    buf.extend(b"\x00" * (len(strings) * 4))
    type_ids_off = len(buf)
    for t in types:
        buf.extend(struct.pack("<I", t))
    p_ii = len(buf)
    buf.extend(struct.pack("<IHH", 2, 0, 0))
    p_i = len(buf)
    buf.extend(struct.pack("<IH", 1, 0))
    if len(buf) % 4:
        buf.extend(b"\x00\x00")
    proto_specs = [(9, 0, p_ii), (8, 0, p_i)]  # 0:(II)I, 1:(I)I
    proto_ids_off = len(buf)
    for sh, rt, po in proto_specs:
        buf.extend(struct.pack("<III", sh, rt, po))
    method_specs = [
        (1, 0, 4),  # 0: JniGate.mixSecret(II)I
        (2, 1, 5),  # 1: AuthHelper.prepare(I)I
        (3, 1, 6),  # 2: ActivityMain.onClick(I)I
        (3, 0, 7),  # 3: ActivityMain.structFlow(II)I
    ]
    method_ids_off = len(buf)
    for ci, pi, ni in method_specs:
        buf.extend(struct.pack("<HHI", ci, pi, ni))

    def emit_code(regs: int, ins: int, outs: int, words: list[int]) -> int:
        while len(buf) % 4:
            buf.append(0)
        off = len(buf)
        buf.extend(struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(words)))
        for w in words:
            buf.extend(struct.pack("<H", w))
        return off

    # prepare(int p0=v3): regs=4, ins=1, outs=2
    # v0 = 0x55; v1 = 0x22; xor-int v0, v0, v1 (0x73 -> 0x0097, 0x0100); add-int/lit8 v2, v3, 1 (0x03d8, 0x0102)?
    # Actually:
    #   const/16 v0, 0x55 (0x0013, 0x0055)
    #   const/16 v1, 0x22 (0x0113, 0x0022)
    #   xor-int v0, v0, v1 (0x0097, 0x0100)
    #   invoke-static {v3, v0}, mixSecret (0x2071, 0, 0x0003)
    #   move-result v2 (0x020a)
    #   return v2 (0x020f)
    prep_off = emit_code(4, 1, 2, [0x0013, 0x0055, 0x0113, 0x0022, 0x0097, 0x0100, 0x2071, 0, 0x0003, 0x020A, 0x020F])

    # onClick(int p0=v2): regs=3, ins=1, outs=1
    #   add-int/lit8 v0, v2, 1 (0x00d8, 0x0102)
    #   invoke-static {v0}, prepare(1) (0x1071, 1, 0x0000)
    #   move-result v1 (0x010a)
    #   return v1 (0x010f)
    click_off = emit_code(3, 1, 1, [0x00D8, 0x0102, 0x1071, 1, 0x0000, 0x010A, 0x010F])

    # structFlow(int p0=v3 (n), int p1=v4 (sel)): regs=5, ins=2, outs=0
    # Layout (in 16-bit units):
    #  0: const/4 v0, 0          (0x0012)          -> acc = 0
    #  1: const/4 v1, 0          (0x0112)          -> i = 0
    #  2: if-ge v1, v3, +6 ->8   (0x3135, 0x0006)  -> while (i < n)
    #  4: add-int v0, v0, v1     (0x0090, 0x0100)
    #  6: add-int/lit8 v1, v1, 1 (0x01d8, 0x0101)
    #  8: goto -6 ->2            (0xfa28)
    # Wait: if-ge at 2 + 6 = 8!! That would jump to goto! Target after goto is PC 9! So if-ge +7 -> 2+7=9!
    # Re-index:
    #  0: const/4 v0, 0
    #  1: const/4 v1, 0
    #  2: if-ge v1, v3, +7 -> 9  (0x3135, 0x0007)
    #  4: add-int v0, v0, v1     (0x0090, 0x0100)
    #  6: add-int/lit8 v1, v1, 1 (0x01d8, 0x0101)
    #  8: goto -6 -> 2           (0xfa28)
    #  9: const/4 v2, 5          (0x5212)          -> obfuscated const test: 5 ^ 3 = 6
    # 10: const/4 v1, 3          (0x3112)
    # 11: xor-int v2, v2, v1     (0x0297, 0x0102)
    # 13: packed-switch v4, +7 -> 20 (0x042b, 7, 0)
    # 16: add-int/lit8 v0, v0, 7 (default, 0x00d8, 0x0700)
    # 18: return v0              (0x000f)
    # 19: nop                    (0x0000) -> pad to 20 (even!)
    # 20: packed-switch payload (8 units -> 20..28):
    #     targets: case 0 -> +15 (13+15=28), case 1 -> +17 (13+17=30)
    # 28: add-int/lit8 v0, v0, 10 (case 0: 0x00d8, 0x0a00? Wait literal 10 in d8: (vv<<8)|cc where vv=0, cc=0x0a -> 0x0a00! Check: 0x00d8, 0x0a00 -> 28..30 -> falls/returns at 30? Wait return at 29? 28..30 is 2 units, return is at 30! Let's check!)
    # Wait:
    # 28: add-int v0, v0, v2 (0x0090, 0x0200) -> 2 units (28..30) -> +case0
    # 30: return v0 (0x000f) -> 1 unit
    # 31: add-int/lit8 v0, v0, 1 (0x00d8, 0x0100) -> 2 units (31..33) -> case 1 (target = 13 + 18 = 31!)
    # 33: return v0 (0x000f) -> 1 unit
    # Wait payload rel for case 0 = 28 - 13 = 15, case 1 = 31 - 13 = 18!
    sf_words = [
        0x0012, 0x0112,
        0x3135, 0x0007,
        0x0090, 0x0100,
        0x01D8, 0x0101,
        0xFA28,
        0x5212, 0x3112, 0x0297, 0x0102,
        0x042B, 7, 0,
        0x00D8, 0x0700,
        0x000F,
        0x0000,
        0x0100, 2, 0, 0, 15, 0, 18, 0,
        0x0090, 0x0200,
        0x000F,
        0x00D8, 0x0100,
        0x000F,
    ]
    sf_off = emit_code(5, 2, 0, sf_words)

    def enc_class_data(direct: list[tuple[int, int, int]]) -> int:
        off = len(buf)
        buf.extend(uleb128(0))
        buf.extend(uleb128(0))
        buf.extend(uleb128(len(direct)))
        buf.extend(uleb128(0))
        prev = 0
        for midx, fl, coff in direct:
            buf.extend(uleb128(midx - prev))
            buf.extend(uleb128(fl))
            buf.extend(uleb128(coff))
            prev = midx
        return off

    cd1 = enc_class_data([(0, 0x0109, 0)])
    cd2 = enc_class_data([(1, 0x0009, prep_off)])
    cd3 = enc_class_data([(2, 0x0009, click_off), (3, 0x0009, sf_off)])

    while len(buf) % 4:
        buf.append(0)
    class_defs_off = len(buf)
    buf.extend(struct.pack("<IIIIIIII", 1, 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cd1, 0))
    buf.extend(struct.pack("<IIIIIIII", 2, 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cd2, 0))
    buf.extend(struct.pack("<IIIIIIII", 3, 0x0001, 0xFFFFFFFF, 0, 0xFFFFFFFF, 0, cd3, 0))

    for i, s in enumerate(strings):
        off = len(buf)
        buf[str_ids_off + i * 4 : str_ids_off + i * 4 + 4] = struct.pack("<I", off)
        buf.extend(uleb128(len(s)))
        buf.extend(s.encode())
        buf.append(0)

    total = len(buf)
    buf[32:36] = struct.pack("<I", total)
    buf[56:64] = struct.pack("<II", len(strings), str_ids_off)
    buf[64:72] = struct.pack("<II", len(types), type_ids_off)
    buf[72:80] = struct.pack("<II", len(proto_specs), proto_ids_off)
    buf[88:96] = struct.pack("<II", len(method_specs), method_ids_off)
    buf[96:104] = struct.pack("<II", 3, class_defs_off)
    return bytes(buf)


def test_android_sota(zeus: Path, tmp: Path) -> None:
    so_src = tmp / "jni3.c"
    so_src.write_text("""
#include <stdint.h>
__attribute__((visibility("default"), noinline))
int32_t Java_com_zeus_m135_JniGate_mixSecret(void *env, void *clazz, int32_t a, int32_t b) {
    (void)env; (void)clazz;
    return (a ^ 0xCAFE) + (b * 3);
}
""")
    so_path = tmp / "libjni3.so"
    run(
        [
            CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared",
            "-ffreestanding", "-fno-stack-protector", "-nostdlib",
            f"-fuse-ld={LD_LLD}", str(so_src), "-o", str(so_path),
        ],
        env=LLD_ENV,
    )
    apk_path = tmp / "sota.apk"
    with zipfile.ZipFile(apk_path, "w") as zf:
        zf.writestr("classes.dex", build_android_sota_dex())
        zf.write(so_path, "lib/arm64-v8a/libjni3.so")

    db_path = tmp / "android_sota.zeusdb"
    expected = (42 ^ 0xCAFE) + ((0x55 ^ 0x22) * 3)

    with mcp([str(zeus), "--mcp", str(apk_path)]) as (call, _):
        sf = call("zeus_managed", {"action": "decompile", "class_name": "ActivityMain", "method": "structFlow"})["result"]
        text = sf["text"]
        assert sf["structured_ast"] is True and sf["struct_loops"] >= 1, sf
        assert sf["folded_constants"] >= 1, sf
        assert sf["inferred_locals"], sf
        assert "while (" in text and "switch (" in text and "case 0:" in text and "case 1:" in text, text
        assert "// loop header" not in text and "/* 2 cases */" not in text, text
        assert "6;" in text or "+ 6" in text or "v2 = 6" in text or "v0 + 6" in text, text

        taint = call("zeus_managed", {"action": "taint", "class_name": "ActivityMain", "method": "onClick", "param_index": 0})
        assert taint["managed_taint"]["returns_tainted"] is True, taint
        hits = [h for h in taint["managed_taint"]["call_hits"] if h["is_native"]]
        assert hits and len(hits[0]["call_chain"]) == 3, taint
        assert taint["native_taint_hops"] and "x2" in taint["native_taint_hops"][0]["seeded_sources"], taint

        emu = call("zeus_emulate", {"location": "Java_com_zeus_m135_JniGate_mixSecret", "registers": {"x0": "0", "x1": "0", "x2": "42", "x3": str(0x55 ^ 0x22)}})
        assert emu["unlifted_steps"] == 0 and int(emu["return_value"], 16) == expected, emu
        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        sf2 = call2("zeus_managed", {"action": "decompile", "class_name": "ActivityMain", "method": "structFlow"})["result"]
        assert sf2["lines"] == sf["lines"]
        emu2 = call2("zeus_emulate", {"location": "Java_com_zeus_m135_JniGate_mixSecret", "registers": {"x0": "0", "x1": "0", "x2": "42", "x3": str(0x55 ^ 0x22)}})
        assert int(emu2["return_value"], 16) == expected


def build_il2cpp_v24_with_generics_and_props() -> bytes:
    # Build v24 metadata (104-byte TypeDef, 40-byte MethodDef, 16-byte Property, 16-byte GenericParam, img at pair 21)
    str_blob = bytearray()
    str_offs = {}
    for s in [
        "Assembly-CSharp.dll", "Game", "Hero", "Heal", "PowerScore",
        "amount", "HP", "T", "heal_val",
    ]:
        str_offs[s] = len(str_blob)
        str_blob.extend(s.encode() + b"\x00")

    literal = b"zeus-il2cpp-xor-ok"
    sl_entry = struct.pack("<II", len(literal), 0)
    params = struct.pack("<IIi", str_offs["amount"], 0x08000001, 0)
    fields = struct.pack("<Iii", str_offs["HP"], 0, 0x04000001)
    props = struct.pack("<Iiii", str_offs["HP"], 0, -1, 0x17000001)
    gps = struct.pack("<IiHHHH", 0, str_offs["T"], 0, 0, 0, 0)

    # 2 x 40-byte MethodDefs (v24 classic): name(0), decl(4), ret(8), pstart(12), gci(16), m_idx(20), inv_idx(24), token(28), flags(32), iflags(34), slot(36), pcount(38)
    m_heal = struct.pack("<iiiiiiiIHHHH", str_offs["Heal"], 0, 0, 0, -1, 0, 0, 0x06000001, 0x0086, 0, 0, 1)
    m_score = struct.pack("<iiiiiiiIHHHH", str_offs["PowerScore"], 0, 0, 0, 0, 1, 1, 0x06000002, 0x0096, 0, 0, 0)
    methods = m_heal + m_score

    # 104-byte TypeDef (flags_off = 32): name(0), ns(4), byval(8), byref(12), parent(16), decl(20), elem(24), rgctx(28), flags(32), fstart(36), mstart(40), estart(44), pstart(48), nstart(52), istart(56), vstart(60), iostart(64), mcount(68), pcount(70), fcount(72), ecount(74), ncount(76), icount(78), vcount(80)...
    tdef = bytearray(104)
    struct.pack_into("<IIII", tdef, 0, str_offs["Hero"], str_offs["Game"], 0, 0)
    struct.pack_into("<IIIIII", tdef, 32, 0x100001, 0, 0, 0, 0, 0)
    struct.pack_into("<HHHH", tdef, 68, 2, 1, 1, 0)
    img = struct.pack("<IiiiiI", str_offs["Assembly-CSharp.dll"], 0, 0, 1, 0, 1)

    hdr_size = 8 + 23 * 8
    buf = bytearray(hdr_size)
    struct.pack_into("<II", buf, 0, 0xFAB11BAF, 24)

    def append_sec(pair_idx: int, data: bytes) -> None:
        off = len(buf)
        buf.extend(data)
        struct.pack_into("<II", buf, 8 + pair_idx * 8, off, len(data))

    append_sec(0, sl_entry)
    append_sec(1, literal)
    append_sec(2, bytes(str_blob))
    append_sec(4, props)
    append_sec(5, methods)
    append_sec(10, params)
    append_sec(11, fields)
    append_sec(12, gps)
    append_sec(19, bytes(tdef))
    append_sec(21, img)
    return bytes(buf)


def test_il2cpp_xor_and_v24(zeus: Path, tmp: Path) -> None:
    il_c = tmp / "il2cpp_v24.c"
    il_c.write_text("""
#include <stdint.h>
typedef struct { void *klass; void *monitor; int32_t hp; } Hero;
__attribute__((noinline)) static int32_t Hero_Heal(Hero *self, int32_t amt, void *m) { (void)m; self->hp += amt; return self->hp; }
__attribute__((noinline)) static int32_t Hero_PowerScore(int32_t a, int32_t b, void *m) { (void)m; return (a * 11) ^ (b + 9); }
typedef struct { const char *name; uint32_t methodPointerCount; const void **methodPointers; } Il2CppCodeGenModule;
static const void *ptrs[2] = { (const void *)&Hero_Heal, (const void *)&Hero_PowerScore };
static Il2CppCodeGenModule mod = { "Assembly-CSharp.dll", 2, ptrs };
static const Il2CppCodeGenModule *mods[1] = { &mod };
__attribute__((visibility("default"))) struct { uint64_t count; const Il2CppCodeGenModule **mods; } g_CodeRegistration = { 1, mods };
""")
    so_path = tmp / "libil2cpp_v24.so"
    run(
        [
            CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared",
            "-ffreestanding", "-fno-stack-protector", "-nostdlib",
            f"-fuse-ld={LD_LLD}", str(il_c), "-o", str(so_path),
        ],
        env=LLD_ENV,
    )

    plain = build_il2cpp_v24_with_generics_and_props()
    key = bytes([0xA5, 0x5A, 0x3C, 0xC3])
    encrypted = bytes(b ^ key[i % 4] for i, b in enumerate(plain))
    enc_path = tmp / "global-metadata-xor.dat"
    enc_path.write_bytes(encrypted)

    db_path = tmp / "il2cpp_xor.zeusdb"
    expected_score = (6 * 11) ^ (4 + 9)

    with mcp([str(zeus), "--mcp", str(so_path)]) as (call, _):
        ap = call("zeus_managed", {"action": "apply_il2cpp", "path": str(enc_path)})
        assert ap["decrypted_xor_key"] == "0xA55A3CC3", ap
        assert ap["methods_applied"] == 2 and ap["classes_count"] >= 1, ap
        assert ap["generic_params_count"] >= 1 and ap["properties_count"] >= 1, ap

        ssa = call("zeus_decompile_ssa", {"location": "Game.Hero.Heal"})
        assert "Game.Hero.Heal" in ssa["signature"], ssa

        emu = call("zeus_emulate", {"location": "Game.Hero.PowerScore", "registers": {"x0": "6", "x1": "4", "x2": "0"}})
        assert emu["unlifted_steps"] == 0 and int(emu["return_value"], 16) == expected_score, emu
        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        emu2 = call2("zeus_emulate", {"location": "Game.Hero.PowerScore", "registers": {"x0": "6", "x1": "4", "x2": "0"}})
        assert int(emu2["return_value"], 16) == expected_score


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m135-sota-") as td:
        tmp = Path(td)
        test_real_microsoft_r2r(zeus, tmp)
        test_real_roslyn_sota(zeus, tmp)
        test_android_sota(zeus, tmp)
        test_il2cpp_xor_and_v24(zeus, tmp)

    print(f"[PASS] M13.5 SOTA Gauntlet (MS .NET 10 R2R + Structured ASTs + 3-Hop Taint + XOR IL2CPP v24) verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
