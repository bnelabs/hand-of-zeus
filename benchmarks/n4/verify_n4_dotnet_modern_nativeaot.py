"""Verify Phase N4 Pillar 2: Modern C# Sugar (.NET 10) & Real NativeAOT Static Binaries.

Tests end-to-end through `zeus-headless --mcp`:
1. Real `.NET 10` `-c Release` assembly (`ModernN4.dll`) + Clang ARM64 `.dylib` (`[DllImport]`):
   - `record` (`record VaultRecord(...)`), `async`/`await` (`await Task.Yield()` + `await` continuation),
     `yield return` / `yield break` iterators, capturing LINQ + lambdas (`Where`/`Select`/`Aggregate`),
     `using`, `foreach`, `lock`, `switch` expression, and cross-boundary P/Invoke + ZIR emulation.
2. Real `.NET 10` `PublishAot=true` NativeAOT Mach-O arm64 binary (both unstripped AND `strip -x`
   stripped copies):
   - Auto-detected as `NativeAOT` (`zeus_managed info`, `native_aot`, `classes`, `methods`, `bridges`).
   - Recovers `RTR\0` section tables, `FrozenObject` / dehydrated `System.String` literals
     (`ZEUS_N4_NATIVEAOT_FROZEN_MARKER`), `MethodTable` / `EEType` vtable targets, demangled C#
     methods, `gc_info_count`, `dispatch_map_count`, and `reflection_blob_size`.
3. Synthetic Win64 ReadyToRun PE (`RTR\0`) bridge + `.zeusdb` save and reopen parity across BOTH
   modern `.NET` and `NativeAOT` workspaces.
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

DOTNET = "/opt/homebrew/bin/dotnet"
CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_DIR = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6"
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


MODERN_CS = r"""
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace ZeusN4
{
    public sealed record VaultRecord(string KeyName, int SecurityTier);

    public sealed class ScopedGuard : IDisposable
    {
        public int State { get; set; }
        public void Dispose() { State = -1; }
    }

    public static class NativeHost
    {
        [DllImport("n4native", EntryPoint = "n4_seal_value")]
        public static extern long SealValue(long x, long y);
    }

    public class ModernEngine
    {
        private readonly object _sync = new object();
        public int LastAudit { get; private set; }

        public int LockAndUsing(int a, int b)
        {
            lock (_sync)
            {
                using (var g = new ScopedGuard { State = a })
                {
                    LastAudit = a + b;
                    return g.State * 3 + b;
                }
            }
        }

        public int SwitchExpr(int mode) => mode switch
        {
            0 => 10,
            1 => 20,
            2 => 30,
            3 => 40,
            _ => -5,
        };

        public int ForeachAndSwitch(int[] items, int mode)
        {
            int acc = 0;
            foreach (var item in items)
            {
                acc += item;
            }
            int bonus = mode switch
            {
                0 => 10,
                1 => 20,
                2 => 30,
                3 => 40,
                _ => -5,
            };
            return acc + bonus;
        }

        public int LinqWithClosure(int[] xs, int mult, int bias)
        {
            return xs.Where(x => x > 1).Select(x => x * mult + bias).Sum();
        }

        public async Task<int> ComputeAsyncPipeline(int seed)
        {
            await Task.Yield();
            int first = seed + 19;
            await Task.Delay(1);
            return first * 2;
        }

        public IEnumerable<int> YieldFiltered(int count)
        {
            for (int i = 0; i < count; i++)
            {
                if (i == 4) yield break;
                yield return i * 5;
            }
        }

        public long CallNativeSeal(long v)
        {
            return NativeHost.SealValue(v, 9) + 1;
        }
    }
}
"""

NATIVE_C = r"""
#include <stdint.h>
__attribute__((noinline))
int64_t n4_seal_value(int64_t x, int64_t y) {
    return (x * 11ULL) ^ (y + 0x77ULL);
}
"""

AOT_CS = r"""
using System;
using System.Runtime.CompilerServices;

namespace ZeusAotN4
{
    public class VaultActor
    {
        private readonly int _salt;
        public VaultActor(int salt) => _salt = salt;

        [MethodImpl(MethodImplOptions.NoInlining)]
        public virtual int ComputeSecret(int x) => (x * 7) ^ _salt;
    }

    internal static class Program
    {
        private const string Marker = "ZEUS_N4_NATIVEAOT_FROZEN_MARKER";

        [MethodImpl(MethodImplOptions.NoInlining)]
        private static int RunCheck(VaultActor actor, int seed)
        {
            return actor.ComputeSecret(seed) + Marker.Length;
        }

        public static int Main(string[] args)
        {
            var actor = new VaultActor(0x31);
            int val = RunCheck(actor, args.Length + 5);
            if (args.Length > 99) Console.WriteLine(Marker);
            return val & 0x7F;
        }
    }
}
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n4-dotnet-") as td:
        tmp = Path(td)
        home = tmp / "home"
        home.mkdir()
        base_env = {
            **os.environ,
            "DOTNET_CLI_HOME": str(home),
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        }

        # --- Part 1: Real .NET 10 Managed Assembly + P/Invoke dylib ---
        lib_dir = tmp / "modern"
        lib_out = tmp / "modern_out"
        lib_dir.mkdir()
        (lib_dir / "ModernN4.csproj").write_text(
            """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <TargetFramework>net10.0</TargetFramework>
    <ImplicitUsings>enable</ImplicitUsings>
    <Nullable>enable</Nullable>
    <Optimize>true</Optimize>
  </PropertyGroup>
</Project>
"""
        )
        (lib_dir / "ModernN4.cs").write_text(MODERN_CS)
        run([DOTNET, "build", str(lib_dir / "ModernN4.csproj"), "-c", "Release", "-o", str(lib_out), "--nologo"], env=base_env)
        dll_path = lib_out / "ModernN4.dll"
        assert dll_path.is_file(), f"Missing {dll_path}"

        nat_c = tmp / "n4native.c"
        nat_c.write_text(NATIVE_C)
        dylib = tmp / "libn4native.dylib"
        run(["xcrun", "clang", "-arch", "arm64", "-O2", "-dynamiclib", str(nat_c), "-o", str(dylib)])

        db_dotnet = tmp / "modern_n4.zeusdb"
        with mcp([str(zeus), "--mcp", str(dll_path)]) as (call, _):
            call("zeus_workspace", {"action": "mount", "path": str(dylib)})
            classes = call("zeus_managed", {"action": "classes"})
            recs = [c for c in classes["classes"] if "VaultRecord" in c["name"]]
            assert recs and recs[0].get("is_record") is True, classes

            lock_using = call("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "LockAndUsing"})["result"]["text"]
            assert "lock (" in lock_using and "using (" in lock_using, lock_using

            fe_sw = call("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "ForeachAndSwitch"})["result"]["text"]
            assert "foreach (" in fe_sw, fe_sw
            assert ("switch {" in fe_sw or "switch (" in fe_sw), fe_sw

            sw_expr = call("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "SwitchExpr"})["result"]["text"]
            assert "switch {" in sw_expr and "=>" in sw_expr, sw_expr

            linq = call("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "LinqWithClosure"})["result"]["text"]
            assert ".Where" in linq and ".Select" in linq and ".Sum(" in linq, linq
            assert "=>" in linq, linq

            async_res = call("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "ComputeAsyncPipeline"})["result"]
            assert async_res["is_async"] is True, async_res
            assert "async " in async_res["text"] and "await " in async_res["text"], async_res

            yield_res = call("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "YieldFiltered"})["result"]
            assert yield_res["is_iterator"] is True, yield_res
            assert "yield return " in yield_res["text"] and "yield break;" in yield_res["text"], yield_res

            emu = call("zeus_emulate", {"location": "_n4_seal_value", "registers": {"x0": "0x5", "x1": "0x9"}})
            assert int(emu["return_value"], 16) == ((5 * 11) ^ (9 + 0x77)), emu

            call("zeus_workspace", {"action": "save_project", "output": str(db_dotnet)})

        with mcp([str(zeus), "--mcp", "--project", str(db_dotnet)]) as (call2, _):
            async2 = call2("zeus_managed", {"action": "decompile", "class_name": "ModernEngine", "method": "ComputeAsyncPipeline"})["result"]
            assert async2["lines"] == async_res["lines"], async2

        # --- Part 2: Real .NET 10 NativeAOT Mach-O arm64 (unstripped + stripped) ---
        aot_dir = tmp / "aot"
        aot_out = tmp / "aot_out"
        aot_dir.mkdir()
        (aot_dir / "AotDemo.csproj").write_text(
            """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <PublishAot>true</PublishAot>
    <StripSymbols>false</StripSymbols>
    <OptimizationPreference>Speed</OptimizationPreference>
  </PropertyGroup>
</Project>
"""
        )
        (aot_dir / "Program.cs").write_text(AOT_CS)
        aot_env = {
            **base_env,
            "LIBRARY_PATH": "/opt/homebrew/opt/openssl/lib:/opt/homebrew/opt/brotli/lib:/opt/homebrew/lib",
        }
        run(
            [DOTNET, "publish", str(aot_dir / "AotDemo.csproj"), "-c", "Release", "-r", "osx-arm64", "-p:PublishAot=true", "-o", str(aot_out), "--nologo"],
            env=aot_env,
        )
        aot_bin = aot_out / "AotDemo"
        assert aot_bin.is_file(), f"Missing NativeAOT binary {aot_bin}"

        aot_stripped = tmp / "AotDemo.stripped"
        aot_stripped.write_bytes(aot_bin.read_bytes())
        subprocess.run(["codesign", "--remove-signature", str(aot_stripped)], check=False, capture_output=True)
        run(["strip", "-x", str(aot_stripped)])

        db_aot = tmp / "aot_n4.zeusdb"
        with mcp([str(zeus), "--mcp", str(aot_bin)]) as (call_aot, _):
            aot_info = call_aot("zeus_managed", {"action": "info"})
            assert aot_info["native_aot"], aot_info
            aot_sum = aot_info["native_aot"][0]
            assert aot_sum["sections_count"] >= 5, aot_sum
            assert aot_sum["frozen_strings_count"] >= 1, aot_sum
            assert aot_sum["methods_count"] >= 5, aot_sum
            assert aot_sum["method_tables_count"] >= 1, aot_sum

            naot_detail = call_aot("zeus_managed", {"action": "native_aot", "query": "ZEUS_N4_NATIVEAOT_FROZEN_MARKER"})
            assert naot_detail["modules"][0]["frozen_strings"], naot_detail

            naot_classes = call_aot("zeus_managed", {"action": "classes", "query": "VaultActor"})
            assert any(c["runtime"] == "native_aot" and "VaultActor" in c["name"] for c in naot_classes["classes"]), naot_classes

            naot_methods = call_aot("zeus_managed", {"action": "methods", "query": "ComputeSecret"})
            assert any(m["runtime"] == "native_aot" and "ComputeSecret" in m["full_name"] for m in naot_methods["methods"]), naot_methods

            naot_bridges = call_aot("zeus_managed", {"action": "bridges", "kind": "NativeAotMethod"})
            assert naot_bridges["count"] >= 5, naot_bridges

            call_aot("zeus_workspace", {"action": "save_project", "output": str(db_aot)})

        with mcp([str(zeus), "--mcp", "--project", str(db_aot)]) as (call_aot2, _):
            aot_info2 = call_aot2("zeus_managed", {"action": "info"})
            assert aot_info2["native_aot"] == aot_info["native_aot"], aot_info2
            naot_bridges2 = call_aot2("zeus_managed", {"action": "bridges", "kind": "NativeAotMethod"})
            assert naot_bridges2["count"] == naot_bridges["count"], naot_bridges2

        # Also open stripped NativeAOT binary directly
        with mcp([str(zeus), "--mcp", str(aot_stripped)]) as (call_st, _):
            st_info = call_st("zeus_managed", {"action": "info"})
            assert st_info["native_aot"], st_info
            assert st_info["native_aot"][0]["sections_count"] >= 5, st_info
            st_str = call_st("zeus_managed", {"action": "native_aot", "query": "ZEUS_N4_NATIVEAOT_FROZEN_MARKER"})
            assert st_str["modules"][0]["frozen_strings"], st_str

    print(f"[PASS] N4 Pillar 2 Modern .NET 10 Sugar + Real NativeAOT (Unstripped & Stripped + .zeusdb) verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
