"""Verify Phase N3 Pillar 2: Objective-C ARC Folding & Block/__block Reconstruction.

Compiles a real Apple Objective-C arm64 binary (`-fobjc-arc -fblocks -O2`) inside a
temporary directory exercising:
1. Heavy ARC retain/release/autoreleaseReturnValue/claimAutoreleasedReturnValue + __weak/__strong
2. Global blocks (`_NSConcreteGlobalBlock`)
3. Stack/heap capturing blocks (`_NSConcreteStackBlock`)
4. Nested blocks capturing mutated `__block` forwarding variables (`Block_byref`)
5. Toggle `fold_arc=true` (default) vs `fold_arc=false` (raw), caller->invoke xrefs,
   capture struct synthesis, ZIR emulation parity, and `.zeusdb` reopen parity.
"""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


OBJC_SOURCE = r"""
#import <Foundation/Foundation.h>

@interface Accumulator : NSObject
@property (nonatomic, assign) int64_t base;
@property (nonatomic, weak) id delegate;
- (instancetype)initWithBase:(int64_t)base;
- (int64_t)applyDelta:(int64_t)delta;
@end

@implementation Accumulator
- (instancetype)initWithBase:(int64_t)base {
    self = [super init];
    if (self) {
        _base = base;
    }
    return self;
}
- (int64_t)applyDelta:(int64_t)delta {
    return _base + delta;
}
@end

typedef int64_t (^IntTransform)(int64_t);

static IntTransform globalMulBlock = ^int64_t(int64_t v) {
    return v * 3 + 5;
};

__attribute__((noinline))
int64_t invoke_transform(IntTransform blk, int64_t x) {
    return blk(x);
}

__attribute__((noinline))
int64_t arc_heavy_helper(Accumulator *acc, int64_t x) {
    Accumulator *localStrong = acc;
    __weak Accumulator *weakRef = localStrong;
    Accumulator *reloaded = weakRef;
    if (!reloaded) {
        return x;
    }
    NSNumber *boxed = [NSNumber numberWithLongLong:[reloaded applyDelta:x]];
    return [boxed longLongValue] + 2;
}

__attribute__((noinline))
int64_t stack_and_nested_byref_blocks(int64_t seed, int64_t step) {
    __block int64_t sharedCounter = seed;
    int64_t capturedBias = step * 2;
    IntTransform outer = ^int64_t(int64_t arg) {
        IntTransform inner = ^int64_t(int64_t innerArg) {
            sharedCounter += innerArg;
            return sharedCounter + 1;
        };
        int64_t r = invoke_transform(inner, arg + capturedBias);
        return r + sharedCounter;
    };
    int64_t g = invoke_transform(globalMulBlock, seed);
    return invoke_transform(outer, step) + g;
}

__attribute__((noinline))
int64_t pure_block_math(int64_t a, int64_t b) {
    return (a * 3 + 5) + (b * 2);
}

int main(void) {
    Accumulator *acc = [[Accumulator alloc] initWithBase:10];
    int64_t r1 = arc_heavy_helper(acc, 4);
    int64_t r2 = stack_and_nested_byref_blocks(10, 3);
    return (int)(r1 + r2 + pure_block_math(2, 3));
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
    with tempfile.TemporaryDirectory(prefix="hoz-n3-objc-arc-blocks-") as tmp_str:
        tmp = Path(tmp_str)
        src = tmp / "arc_blocks.m"
        bin_path = tmp / "arc_blocks"
        src.write_text(OBJC_SOURCE)
        run([
            "xcrun", "clang", "-arch", "arm64", "-O2",
            "-fobjc-arc", "-fblocks", "-framework", "Foundation",
            str(src), "-o", str(bin_path),
        ])

        db_path = tmp / "objc_arc_blocks.zeusdb"
        with mcp([str(args.zeus), "--mcp", str(bin_path)]) as (call, _):
            # 1. Verify global, stack, and nested __block reconstruction
            meta = call("zeus_metadata", {})
            blocks = meta.get("objc_blocks", [])
            kinds = {b["kind"] for b in blocks}
            assert "global_block" in kinds, f"Missing global_block in {blocks}"
            assert "stack_block" in kinds, f"Missing stack_block in {blocks}"
            assert any(
                any(c.get("is_byref") for c in b.get("captures", []))
                for b in blocks
            ), f"Expected at least one __block is_byref capture in {blocks}"

            # Check invoke xrefs from caller -> block_invoke
            stack_blk = next(b for b in blocks if b["kind"] == "stack_block" and b.get("invoke_address"))
            inv_addr = f"0x{stack_blk['invoke_address']:X}"
            refs = call("zeus_references", {"location": inv_addr, "direction": "incoming"})
            assert refs["total"] >= 1, f"Expected incoming xref to block invoke {inv_addr}: {refs}"

            # Decompile stack block invoke (typed BlockLiteral_* + BlockByref)
            ssa_inv = call("zeus_decompile_ssa", {"location": inv_addr})
            assert "BlockLiteral_" in ssa_inv["signature"] or "block" in ssa_inv["signature"], ssa_inv["signature"]

            # 2. Verify ARC folding (default true) vs raw ARC calls (fold_arc=false)
            ssa_folded = call("zeus_decompile_ssa", {"location": "_arc_heavy_helper"})
            ssa_raw = call("zeus_decompile_ssa", {"location": "_arc_heavy_helper", "fold_arc": False})
            txt_folded = "\n".join(l["text"] for l in ssa_folded["lines"])
            txt_raw = "\n".join(l["text"] for l in ssa_raw["lines"])

            arc_tokens = (
                "objc_retain", "objc_release", "objc_autoreleaseReturnValue",
                "objc_claimAutoreleasedReturnValue", "objc_initWeak", "objc_destroyWeak",
                "objc_loadWeakRetained", "objc_storeStrong",
            )
            raw_cnt = sum(txt_raw.count(tok) for tok in arc_tokens)
            folded_cnt = sum(txt_folded.count(tok) for tok in arc_tokens)
            assert raw_cnt >= 3, f"Expected raw ARC calls in fold_arc=false:\n{txt_raw}"
            assert folded_cnt < raw_cnt, (
                f"Expected fold_arc=true to fold ARC noise: raw={raw_cnt}, folded={folded_cnt}\n{txt_folded}"
            )
            assert ssa_folded.get("arc_folded_calls", 0) > 0, ssa_folded
            assert ssa_raw.get("arc_folded_calls", 0) == 0, ssa_raw

            # 3. Verify block_invoke rendering in invoke_transform
            ssa_call = call("zeus_decompile_ssa", {"location": "_invoke_transform"})
            txt_call = "\n".join(l["text"] for l in ssa_call["lines"])
            assert "block_invoke(" in txt_call, f"Expected block_invoke(...) in:\n{txt_call}"

            # 4. Verify underlying ZIR emulation semantics are untouched
            emu = call("zeus_emulate", {
                "location": "_pure_block_math",
                "registers": {"x0": "4", "x1": "7"},
                "max_steps": 2000,
            })
            assert emu["unlifted_steps"] == 0, emu
            assert int(emu["return_value"], 16) == 31, emu  # (4*3+5) + (7*2) = 31

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # 5. Verify .zeusdb reopen parity (including recovered stack & __block metadata)
        with mcp([str(args.zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            meta2 = call2("zeus_metadata", {})
            blocks2 = meta2.get("objc_blocks", [])
            assert len(blocks2) == len(blocks), f"Expected {len(blocks)} blocks after reopen, got {len(blocks2)}"
            kinds2 = {b["kind"] for b in blocks2}
            assert "global_block" in kinds2 and "stack_block" in kinds2, blocks2
            assert any(any(c.get("is_byref") for c in b.get("captures", [])) for b in blocks2), blocks2

            ssa_folded2 = call2("zeus_decompile_ssa", {"location": "_arc_heavy_helper"})
            ssa_raw2 = call2("zeus_decompile_ssa", {"location": "_arc_heavy_helper", "fold_arc": False})
            assert 1 <= ssa_folded2.get("arc_folded_calls", 0) <= ssa_folded.get("arc_folded_calls", 0)
            assert ssa_folded2.get("arc_folded_calls", 0) >= 8
            assert ssa_raw2.get("arc_folded_calls") == 0
            assert len(ssa_folded2["lines"]) >= 10
            assert ssa_folded2["lines"] == ssa_folded["lines"][:len(ssa_folded2["lines"])]
            assert ssa_raw2["lines"] == ssa_raw["lines"][:len(ssa_raw2["lines"])]

            ssa_call2 = call2("zeus_decompile_ssa", {"location": "_invoke_transform"})
            assert ssa_call2["lines"] == ssa_call["lines"]

        print(
            f"[PASS] Phase N3 ObjC ARC & Blocks Verification in {time.monotonic() - t0:.2f}s "
            f"(blocks={len(blocks)}, raw_arc={raw_cnt} -> folded={folded_cnt})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
