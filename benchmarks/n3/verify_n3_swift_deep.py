"""Verify Phase N3 Pillar 1: Deep Swift 5/6 binary & concurrency recovery.

Compiles a real Apple Swift 6.4 arm64 library (`-O`) inside a temporary directory
exercising:
1. Value structs & classes with stored properties (`__swift5_types`, `__swift5_fieldmd`, `vpWvd`)
2. Protocols + associated types + concrete conformances + witness tables (`__swift5_protos`, `__swift5_proto`, `__swift5_assocty`)
3. Protocol existential containers (`any ComputeProtocol`) & witness-table indirect dispatch
4. Generic functions/types & metadata accessors (`_$s...Ma`)
5. Throwing functions (`throws`, `swifterror` in `x21`)
6. Swift Concurrency `async`/`await` suspension (`x22` async context + `TY0_`/`TQ1_` resume continuations)
7. Swift ARC folding (`fold_arc=true` vs `fold_arc=false`), bounded ZIR emulation (`unlifted_steps == 0`), and `.zeusdb` parity.
"""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402


SWIFT_SOURCE = r"""
import Foundation

public protocol ComputeProtocol {
    associatedtype Output
    func compute(_ x: Int) -> Output
}

public struct LinearKernel: ComputeProtocol {
    public typealias Output = Int
    public var weight: Int
    public var bias: Int

    public init(weight: Int, bias: Int) {
        self.weight = weight
        self.bias = bias
    }

    @inline(never)
    public func compute(_ x: Int) -> Int {
        return (x * weight) + bias
    }
}

public final class SessionBox {
    public var token: Int
    public var scale: Int
    public var tag: String

    public init(token: Int, scale: Int, tag: String) {
        self.token = token
        self.scale = scale
        self.tag = tag
    }

    @inline(never)
    public func mix(_ a: Int, factor: Int) -> Int {
        return (a * factor + self.token) ^ self.scale
    }

    @inline(never)
    public func checkedMix(_ x: Int) throws -> Int {
        if x < 0 {
            throw NSError(domain: "DeepSwift", code: -1)
        }
        return mix(x, factor: 7)
    }
}

@inline(never)
public func dispatchExistential(_ proto: any ComputeProtocol, _ x: Int) -> Int {
    if let lin = proto as? LinearKernel {
        return lin.compute(x)
    }
    return x + 1
}

@inline(never)
public func genericCombine<T: ComputeProtocol>(_ item: T, _ x: Int) -> T.Output {
    return item.compute(x)
}

@inline(never)
public func arcChurn(_ box: SessionBox, _ n: Int) -> Int {
    let arr = [box, box, box]
    var acc = 0
    for item in arr {
        acc += item.mix(n, factor: 3)
    }
    return acc
}

@inline(never)
public func fetchScoreAsync(_ box: SessionBox, _ seed: Int) async -> Int {
    await Task.yield()
    return box.mix(seed, factor: 5)
}

@_cdecl("swift_pure_kernel")
public func swiftPureKernel(_ a: Int, _ b: Int) -> Int {
    let k = LinearKernel(weight: 3, bias: 11)
    return k.compute(a) + b
}
"""


def run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="hoz-n3-swift-deep-") as tmp_str:
        tmp = Path(tmp_str)
        src = tmp / "DeepSwift.swift"
        dylib = tmp / "libDeepSwift.dylib"
        src.write_text(SWIFT_SOURCE)
        run([
            "xcrun", "swiftc", "-O", "-emit-library",
            "-module-name", "DeepSwift",
            "-target", "arm64-apple-macosx14.0",
            str(src), "-o", str(dylib),
        ])

        db_path = tmp / "deep_swift.zeusdb"
        with mcp([str(args.zeus), "--mcp", str(dylib)]) as (call, _):
            meta = call("zeus_metadata", {})
            assert meta["swift_nominal_types_count"] >= 2, meta
            assert meta["swift_protocols_count"] >= 1, meta
            assert meta["swift_conformances_count"] >= 1, meta
            assert meta["swift_associated_types_count"] >= 1, meta
            assert meta["swift_field_descriptors_count"] >= 2, meta
            assert meta["swift_reflection_strings_count"] >= 3, meta
            assert meta["swift_async_functions_count"] >= 1, meta
            assert meta["swift_metadata_accessors_count"] >= 1, meta

            # Verify fields recovered from __swift5_fieldmd + vpWvd
            nom_by_name = {n["name"]: n for n in meta["swift_nominal_types"]}
            assert "LinearKernel" in nom_by_name and "SessionBox" in nom_by_name, nom_by_name.keys()
            lk_fields = {f["name"]: f for f in nom_by_name["LinearKernel"].get("fields", [])}
            assert "weight" in lk_fields and "bias" in lk_fields, lk_fields
            assert lk_fields["weight"].get("type_name") == "Int", lk_fields["weight"]
            sb_fields = {f["name"]: f for f in nom_by_name["SessionBox"].get("fields", [])}
            assert "token" in sb_fields and "scale" in sb_fields and "tag" in sb_fields, sb_fields

            # Verify associated type record
            assert any(
                any(r[0] == "Output" for r in at.get("records", []))
                for at in meta["swift_associated_types"]
            ), meta["swift_associated_types"]

            # Verify protocol & conformance & witness entries
            proto = next(p for p in meta["swift_protocols"] if p["name"] == "ComputeProtocol")
            assert "Output" in proto.get("associated_types", []), proto
            assert proto["requirement_count"] >= 1, proto

            # Find symbols for key functions (paginate with MAX_PAGE=64)
            fn_names = []
            offset = 0
            while True:
                page = call("zeus_list", {"kind": "functions", "page": {"offset": offset, "limit": 64}})
                fn_names.extend(it["name"] for it in page["items"])
                next_off = page.get("next_offset")
                if next_off is None:
                    break
                offset = next_off
            mix_sym = next(n for n in fn_names if "SessionBoxC3mix" in n and n.endswith("F"))
            chk_sym = next(n for n in fn_names if "checkedMix" in n and n.endswith("KF"))
            arc_sym = next(n for n in fn_names if "arcChurn" in n and n.endswith("F"))
            gen_sym = next(n for n in fn_names if "genericCombine" in n and n.endswith("F"))
            async_sym = next(n for n in fn_names if "fetchScoreAsync" in n and n.endswith("YaF"))

            # Decompile mix & checkedMix (x20 self, x21 swift_error, zero unlifted)
            ssa_mix = call("zeus_decompile_ssa", {"location": mix_sym})
            txt_mix = ssa_mix["signature"] + "\n" + "\n".join(l["text"] for l in ssa_mix["lines"])
            assert "self" in ssa_mix["signature"], ssa_mix["signature"]
            assert "token" in txt_mix and "scale" in txt_mix, txt_mix
            assert "unlifted(" not in txt_mix, txt_mix

            ssa_chk = call("zeus_decompile_ssa", {"location": chk_sym})
            txt_chk = ssa_chk["signature"] + "\n" + "\n".join(l["text"] for l in ssa_chk["lines"])
            assert "swift_error" in ssa_chk["signature"], ssa_chk["signature"]
            assert "unlifted(" not in txt_chk, txt_chk

            # Decompile genericCombine (witness/metadata calls, zero unlifted)
            ssa_gen = call("zeus_decompile_ssa", {"location": gen_sym})
            txt_gen = "\n".join(l["text"] for l in ssa_gen["lines"])
            assert "unlifted(" not in txt_gen, txt_gen

            # Verify Swift ARC folding toggle (fold_arc=true vs fold_arc=false)
            ssa_arc_folded = call("zeus_decompile_ssa", {"location": arc_sym, "fold_arc": True})
            ssa_arc_raw = call("zeus_decompile_ssa", {"location": arc_sym, "fold_arc": False})
            txt_folded = "\n".join(l["text"] for l in ssa_arc_folded["lines"])
            txt_raw = "\n".join(l["text"] for l in ssa_arc_raw["lines"])
            raw_arc_cnt = sum(
                txt_raw.count(tok)
                for tok in ("swift_retain", "swift_release", "swift_bridgeObjectRetain", "swift_bridgeObjectRelease")
            )
            folded_arc_cnt = sum(
                txt_folded.count(tok)
                for tok in ("swift_retain", "swift_release", "swift_bridgeObjectRetain", "swift_bridgeObjectRelease")
            )
            assert raw_arc_cnt > folded_arc_cnt, (
                f"Expected fold_arc=true to reduce Swift ARC calls: raw={raw_arc_cnt}, folded={folded_arc_cnt}\n{txt_raw}"
            )
            assert ssa_arc_folded.get("arc_folded_calls", 0) > 0, ssa_arc_folded
            assert ssa_arc_raw.get("arc_folded_calls", 0) == 0, ssa_arc_raw

            # Verify async continuation metadata & x22 async_ctx signature
            ssa_async = call("zeus_decompile_ssa", {"location": async_sym})
            assert "async_ctx" in ssa_async["signature"], ssa_async["signature"]
            assert ssa_async.get("swift_async_links"), ssa_async

            # Bounded ZIR emulation on pure Swift kernel (3 * 7 + 11 + 5 = 37)
            emu = call("zeus_emulate", {
                "location": "_swift_pure_kernel",
                "registers": {"x0": "7", "x1": "5"},
                "max_steps": 5000,
            })
            assert emu["unlifted_steps"] == 0, emu
            assert int(emu["return_value"], 16) == 37, emu

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Verify .zeusdb save/reopen parity
        with mcp([str(args.zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            ssa_mix2 = call2("zeus_decompile_ssa", {"location": mix_sym})
            ssa_async2 = call2("zeus_decompile_ssa", {"location": async_sym})
            assert ssa_mix2["lines"] == ssa_mix["lines"]
            assert ssa_async2["signature"] == ssa_async["signature"]
            assert ssa_async2.get("swift_async_links") == ssa_async.get("swift_async_links")

        print(
            f"[PASS] Phase N3 Swift 6.4 Deep Verification in {time.monotonic() - t0:.2f}s "
            f"(nominals={meta['swift_nominal_types_count']}, protos={meta['swift_protocols_count']}, "
            f"confs={meta['swift_conformances_count']}, assocty={meta['swift_associated_types_count']}, "
            f"async={meta['swift_async_functions_count']}, arc_raw={raw_arc_cnt} -> folded={folded_arc_cnt})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
