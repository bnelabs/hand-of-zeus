"""Verify M13 .NET stack against a real Roslyn .NET 10 assembly + real Clang native library:
1. Real `dotnet build` C# assembly: generics, properties, events, try/catch/finally, using, lock,
   lambdas/closures, async/await IAsyncStateMachine, yield return iterator, LINQ, and [DllImport] P/Invoke.
2. Real `xcrun clang` ARM64 native `.dylib` linked via P/Invoke.
3. Verify ECMA-335 parsing, CIL disassembly, C# SSA decompilation, P/Invoke bridging,
   native parameter type propagation, cross-boundary call_path & taint, and .zeusdb parity.
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

DOTNET = "/opt/homebrew/bin/dotnet"


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


CS_SOURCE = r"""
using System;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Threading.Tasks;

namespace ZeusDemo
{
    public sealed class TempHandle : IDisposable
    {
        public int Value { get; set; }
        public void Dispose() { Value = 0; }
    }

    public static class NativeBridge
    {
        [DllImport("nativecalc", EntryPoint = "native_mix")]
        public static extern long NativeMix(long a, long b);
    }

    public class Vault<T>
    {
        private readonly object _gate = new object();
        public int SecretKey { get; set; }
        public event Action<int>? OnAccess;

        public T Echo(T item) => item;

        public long RunBridge(long x)
        {
            long mixed = NativeBridge.NativeMix(x + 1, 7);
            OnAccess?.Invoke((int)mixed);
            return mixed + 5;
        }

        public int Guarded(int a, int b)
        {
            lock (_gate)
            {
                using (var h = new TempHandle { Value = a })
                {
                    try
                    {
                        if (b == 0) throw new InvalidOperationException("zero");
                        return h.Value / b;
                    }
                    catch (InvalidOperationException)
                    {
                        return -1;
                    }
                    finally
                    {
                        SecretKey = a + b;
                    }
                }
            }
        }

        public int LinqPipeline(int[] items, int factor)
        {
            Func<int, int> scale = x => x * factor + 1;
            return items.Where(x => x > 2).Select(scale).Sum();
        }

        public async Task<int> ComputeAsync(int seed)
        {
            await Task.Yield();
            int next = seed + 42;
            return next;
        }

        public IEnumerable<int> YieldSeq(int n)
        {
            for (int i = 0; i < n; i++)
            {
                yield return i * 3;
            }
            yield break;
        }
    }
}
"""

NATIVE_C = r"""
#include <stdint.h>
__attribute__((noinline))
int64_t native_mix(int64_t a, int64_t b) {
    return (a ^ 0x55AAULL) + (b * 3ULL);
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

    with tempfile.TemporaryDirectory(prefix="zeus-m13-dotnet-") as td:
        tmp = Path(td)
        app_dir = tmp / "app"
        out_dir = tmp / "out"
        home_dir = tmp / "home"
        app_dir.mkdir()
        home_dir.mkdir()

        (app_dir / "ZeusDemo.csproj").write_text(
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
        (app_dir / "Program.cs").write_text(CS_SOURCE)
        dotnet_env = {
            **os.environ,
            "DOTNET_CLI_HOME": str(home_dir),
            "DOTNET_CLI_TELEMETRY_OPTOUT": "1",
        }
        run([DOTNET, "build", str(app_dir / "ZeusDemo.csproj"), "-c", "Release", "-o", str(out_dir), "--nologo"], env=dotnet_env)

        dll_path = out_dir / "ZeusDemo.dll"
        assert dll_path.is_file(), f"Missing {dll_path}"

        nat_c = tmp / "nativecalc.c"
        nat_c.write_text(NATIVE_C)
        dylib_path = tmp / "libnativecalc.dylib"
        run(["xcrun", "clang", "-arch", "arm64", "-O2", "-dynamiclib", str(nat_c), "-o", str(dylib_path)])

        db_path = tmp / "dotnet_m13.zeusdb"
        expected_native = (11 ^ 0x55AA) + (7 * 3)

        with mcp([str(zeus), "--mcp", str(dll_path)]) as (call, _):
            mnt = call("zeus_workspace", {"action": "mount", "path": str(dylib_path)})
            assert mnt["images_count"] == 2, mnt

            info = call("zeus_managed", {"action": "info"})
            assert info["dotnet"] and info["dotnet"][0]["pinvoke_count"] >= 1, info

            dis = call("zeus_managed", {"action": "disassemble", "class_name": "Vault", "method": "RunBridge"})
            assert any("NativeMix" in l for l in dis["lines"]), dis

            dec_bridge = call("zeus_managed", {"action": "decompile", "class_name": "Vault", "method": "RunBridge"})
            assert "NativeMix" in dec_bridge["result"]["text"], dec_bridge

            dec_guarded = call("zeus_managed", {"action": "decompile", "class_name": "Vault", "method": "Guarded"})
            gtext = dec_guarded["result"]["text"]
            assert "try {" in gtext and "catch" in gtext and "finally {" in gtext and "lock (" in gtext, gtext

            dec_linq = call("zeus_managed", {"action": "decompile", "class_name": "Vault", "method": "LinqPipeline"})
            ltext = dec_linq["result"]["text"]
            assert ".Where" in ltext and ".Select" in ltext and ".Sum(" in ltext, ltext

            dec_async = call("zeus_managed", {"action": "decompile", "class_name": "Vault", "method": "ComputeAsync"})
            atext = dec_async["result"]["text"]
            assert dec_async["result"]["is_async"] is True, dec_async
            assert "async " in atext and "await " in atext, atext

            dec_yield = call("zeus_managed", {"action": "decompile", "class_name": "Vault", "method": "YieldSeq"})
            ytext = dec_yield["result"]["text"]
            assert dec_yield["result"]["is_iterator"] is True, dec_yield
            assert "yield return " in ytext, ytext

            bridges = call("zeus_managed", {"action": "bridges", "kind": "PInvokeImport"})
            assert bridges["count"] >= 1, bridges
            assert any(b["native_symbol"] == "native_mix" for b in bridges["bridges"]), bridges

            cp = call("zeus_managed", {"action": "call_path", "from": "RunBridge", "to": "_native_mix"})
            assert cp["found"] is True and cp["hops"] >= 1, cp

            taint = call("zeus_managed", {"action": "taint", "class_name": "Vault", "method": "RunBridge", "param_index": 0})
            assert taint["managed_taint"]["returns_tainted"] is True, taint
            assert taint["native_taint_hops"], taint
            assert taint["native_taint_hops"][0]["native_symbol"] == "native_mix", taint

            ssa = call("zeus_decompile_ssa", {"location": "_native_mix"})
            ssa_sig = ssa["signature"]
            assert "native_mix(" in ssa_sig and ssa_sig.count(",") >= 1, ssa

            emu = call("zeus_emulate", {"location": "_native_mix", "registers": {"x0": "0xB", "x1": "0x7"}})
            assert emu["unlifted_steps"] == 0, emu
            assert int(emu["return_value"], 16) == expected_native, emu

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            bridges2 = call2("zeus_managed", {"action": "bridges", "kind": "PInvokeImport"})
            assert bridges2["bridges"] == bridges["bridges"], bridges2
            dec_async2 = call2("zeus_managed", {"action": "decompile", "class_name": "Vault", "method": "ComputeAsync"})
            assert dec_async2["result"]["lines"] == dec_async["result"]["lines"]
            ssa2 = call2("zeus_decompile_ssa", {"location": "_native_mix"})
            assert ssa2["lines"] == ssa["lines"]
            emu2 = call2("zeus_emulate", {"location": "_native_mix", "registers": {"x0": "0xB", "x1": "0x7"}})
            assert int(emu2["return_value"], 16) == expected_native, emu2

    print(f"[PASS] M13 Real .NET 10 Roslyn Gauntlet + P/Invoke Native Bridge verified in {time.time() - t0:.2f}s (direct + .zeusdb parity)")


if __name__ == "__main__":
    main()
