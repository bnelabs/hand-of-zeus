"""Verify Phase M14.5 SOTA Hardening Capabilities against Real Compiled Adversarial Targets:
1. 5-variable SiMBA, constant-mixed linear MBA, sub-expression MBA, and polynomial MBA (pure Rust).
2. Real compiled (-O2) XOR-encoded multi-block Control-Flow Flattening (ARM64 Mach-O + x86_64 ELF):
   must recover cff_dispatchers_removed >= 1 and 100% behavioral equivalence.
3. Single-seed SMT concolic VM devirtualization (`auto_explore: true`, `max_paths: 8`) on a 3-way
   compiled custom bytecode VM (`a > b`, `a == b`, `a < b`), verified against 6 held-out unseen
   `verify_inputs` across all 3 paths (`unlifted_steps == 0`, `all_equivalent == true`).
4. Auto-vectorized (-O2 SSE2) 2-stage SMC packer unpacking with Shannon entropy telemetry and `.zeusdb` parity.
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

XOR_CFF_C = r"""
#include <stdint.h>

// Uses XOR-encoded state transitions with volatile barriers so -O2 retains the flattened switch.
__attribute__((noinline))
uint64_t xor_cff_fn(uint64_t a, uint64_t b) {
    uint64_t acc = 11ULL;
    uint32_t state = 0x1357U;
    asm volatile("" : "+r"(state), "+r"(acc));
    while (state != 0x9999U) {
        uint32_t cur = state;
        asm volatile("" : "+r"(cur));
        switch (cur) {
            case 0x1357U:
                acc = (a ^ 0x55ULL) + 3ULL;
                asm volatile("" : "+r"(acc));
                state = ((a & 1ULL) != 0ULL) ? (cur ^ 0x1111U) : (cur ^ 0x2222U);
                break;
            case 0x0246U: // 0x1357 ^ 0x1111
                acc = acc * 5ULL + b;
                asm volatile("" : "+r"(acc));
                state = cur ^ 0x3333U; // -> 0x3175
                break;
            case 0x3175U: // 0x1357 ^ 0x2222 AND 0x0246 ^ 0x3333
                acc = (acc + (b ^ 7ULL)) ^ 0x2aULL;
                asm volatile("" : "+r"(acc));
                state = cur ^ 0xa8ecU; // -> 0x9999
                break;
            default:
                state = 0x9999U;
                break;
        }
        asm volatile("" : "+r"(state), "+r"(acc));
    }
    return acc;
}

int main(void) {
    volatile uint64_t r1 = xor_cff_fn(3, 5);
    volatile uint64_t r2 = xor_cff_fn(4, 9);
    return (int)((r1 + r2) & 0x7fULL);
}
"""

# 3-way VM bytecode:
#   0: (LOAD_A, 0)     [a]
#   1: (LOAD_B, 0)     [a, b]
#   2: (JLE, 6)        if a <= b -> pc=6
#   3: (ADD_MBA, 0)    [a + b]
#   4: (XOR_IMM, 0x15) [(a + b) ^ 0x15]
#   5: (HALT, 0)
#   6: (JEQ, 10)       if a == b -> pc=10
#   7: (SUB, 0)        [a - b]
#   8: (ADD_IMM, 10)   [a - b + 10]
#   9: (HALT, 0)
#  10: (MUL2_SUB, 0)   (a * 3 + 7)
#  11: (HALT, 0)
def encode_3way_vm_bytecode() -> list[int]:
    plain = [
        0, 0,       # 0: LOAD_A
        1, 0,       # 1: LOAD_B
        6, 6,       # 2: JLE 6
        2, 0,       # 3: ADD_MBA
        4, 0x15,    # 4: XOR_IMM 0x15
        7, 0,       # 5: HALT
        8, 10,      # 6: JEQ 10
        3, 0,       # 7: SUB
        5, 10,      # 8: ADD_IMM 10
        7, 0,       # 9: HALT
        9, 0,       # 10: EQUAL_FN
        7, 0,       # 11: HALT
    ]
    key = 0x4B
    enc = []
    for b in plain:
        enc.append(b ^ key)
        key = (key * 3 + 5) & 0xFF
    return enc


def make_3way_vm_c(enc_bytes: list[int]) -> str:
    arr = ", ".join(str(b) for b in enc_bytes)
    return f"""
#include <stdint.h>

static const uint8_t VM3_CODE[{len(enc_bytes)}] = {{ {arr} }};

__attribute__((noinline))
uint64_t vm3_execute(uint64_t a, uint64_t b) {{
    uint64_t vstack[16];
    int vsp = 0;
    uint32_t vpc = 0;
    volatile uint64_t junk = 0;

    for (int step = 0; step < 32; step++) {{
        uint8_t k0 = 0x4BU;
        for (uint32_t i = 0; i < vpc * 2U; i++) {{
            k0 = (uint8_t)(k0 * 3U + 5U);
        }}
        uint8_t op = VM3_CODE[vpc * 2U] ^ k0;
        uint8_t k1 = (uint8_t)(k0 * 3U + 5U);
        uint8_t imm = VM3_CODE[vpc * 2U + 1U] ^ k1;
        vpc += 1U;
        junk = (junk ^ ((uint64_t)k1 * 13ULL)) + 0x29ULL;

        switch (op) {{
            case 0: vstack[vsp++] = a; break;
            case 1: vstack[vsp++] = b; break;
            case 2: {{
                uint64_t y = vstack[--vsp];
                uint64_t x = vstack[--vsp];
                vstack[vsp++] = (x ^ y) + 2ULL * (x & y);
                break;
            }}
            case 3: {{
                uint64_t y = vstack[--vsp];
                uint64_t x = vstack[--vsp];
                vstack[vsp++] = x - y;
                break;
            }}
            case 4: vstack[vsp - 1] ^= (uint64_t)imm; break;
            case 5: vstack[vsp - 1] += (uint64_t)imm; break;
            case 6:
                if (vstack[vsp - 2] <= vstack[vsp - 1]) vpc = imm;
                break;
            case 7:
                return vstack[vsp - 1];
            case 8:
                if (vstack[vsp - 2] == vstack[vsp - 1]) vpc = imm;
                break;
            case 9: {{
                uint64_t y = vstack[--vsp];
                uint64_t x = vstack[--vsp];
                vstack[vsp++] = (x * 3ULL + 7ULL) ^ y;
                break;
            }}
            default:
                return 0;
        }}
    }}
    return vstack[0];
}}

int main(void) {{
    volatile uint64_t r = vm3_execute(20, 5) + vm3_execute(7, 7) + vm3_execute(3, 9);
    return (int)(r & 0x7fULL);
}}
"""


SSE2_OEP_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t sse2_oep_fn(uint64_t x) {
    return (x * 7ULL) ^ 0x42ULL;
}
"""

SSE2_STAGE2_C = r"""
#include <stdint.h>

typedef uint64_t (*oep_t)(uint64_t);

__attribute__((noinline))
uint64_t sse2_stage2_fn(const uint8_t *enc_oep, uint32_t len, uint8_t *out_oep, uint8_t key, uint64_t arg) {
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


def extract_text_elf(obj_path: Path) -> bytes:
    data = obj_path.read_bytes()
    e_shoff = struct.unpack_from("<Q", data, 40)[0]
    e_shentsize, e_shnum, e_shstrndx = struct.unpack_from("<HHH", data, 58)
    sh_str_off = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 24)[0]
    sh_str_sz = struct.unpack_from("<Q", data, e_shoff + e_shstrndx * e_shentsize + 32)[0]
    shstr = data[sh_str_off : sh_str_off + sh_str_sz]
    for i in range(e_shnum):
        off = e_shoff + i * e_shentsize
        sh_name = struct.unpack_from("<I", data, off)[0]
        sh_offset, sh_size = struct.unpack_from("<QQ", data, off + 24)
        end = shstr.find(b"\x00", sh_name)
        name = shstr[sh_name:end].decode("ascii", errors="ignore")
        if name == ".text":
            return data[sh_offset : sh_offset + sh_size]
    raise RuntimeError(f"No .text in {obj_path}")


def expected_xor_cff(a: int, b: int) -> int:
    acc = ((a ^ 0x55) + 3) & 0xFFFFFFFFFFFFFFFF
    if (a & 1) != 0:
        acc = (acc * 5 + b) & 0xFFFFFFFFFFFFFFFF
    acc = ((acc + (b ^ 7)) ^ 0x2A) & 0xFFFFFFFFFFFFFFFF
    return acc


def expected_vm3(a: int, b: int) -> int:
    if a > b:
        return ((a + b) ^ 0x15) & 0xFFFFFFFFFFFFFFFF
    if a == b:
        return ((a * 3 + 7) ^ b) & 0xFFFFFFFFFFFFFFFF
    return (a - b + 10) & 0xFFFFFFFFFFFFFFFF


def sym_for(call_fn, base_name: str) -> str:
    funcs = call_fn("zeus_list", {"kind": "functions", "query": base_name, "page": {"limit": 10}})["items"]
    for it in funcs:
        if it["name"] in (base_name, f"_{base_name}"):
            return it["name"]
    raise AssertionError(f"{base_name} not found in {funcs}")


def check_mba_hardening(zeus: Path, bin_path: Path) -> None:
    cases = [
        ("five_var_mba", "((a ^ b) + 2*(a & b)) + ((c | d) + (c & d)) + ((e ^ c) + 2*(e & c)) - c"),
        ("const_mixed_mba", "((x | 255) + (x & 255)) - 255"),
        ("subexpr_mba", "(((x ^ y) + 2*(x & y)) * 3) + 5"),
        ("poly_mba", "((x ^ y) + 2*(x & y)) * (x - y) - x * x + y * y"),
    ]
    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        for tag, expr in cases:
            res = call("zeus_deobf", {"action": "mba_simplify", "expr": expr, "width_bits": 64})
            assert res.get("verified_by"), (tag, res)
            assert res["changed"] is True, (tag, res)
            assert res["cost_after"] < res["cost_before"], (tag, res)


def check_xor_cff(zeus: Path, bin_path: Path, is_arm64: bool, tag: str) -> None:
    r0, r1 = ("x0", "x1") if is_arm64 else ("rdi", "rsi")
    inputs = [{r0: 3, r1: 5}, {r0: 4, r1: 9}, {r0: 15, r1: 1}]
    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        sym = sym_for(call, "xor_cff_fn")
        res = call("zeus_deobf", {"action": "deobfuscate", "location": sym, "test_inputs": inputs})
        assert res["unlifted_steps"] == 0, (tag, res)
        assert res["all_equivalent"] is True, (tag, res)
        assert res["deobf_report"]["cff_dispatchers_removed"] >= 1, (tag, res["deobf_report"])
        for chk, inp in zip(res["equivalence_checks"], inputs):
            exp = expected_xor_cff(inp[r0], inp[r1])
            assert chk["original_return"] == exp and chk["deobf_return"] == exp, (tag, chk, exp)


def check_vm3_concolic(zeus: Path, bin_path: Path, is_arm64: bool, db_path: Path, tag: str) -> None:
    r0, r1 = ("x0", "x1") if is_arm64 else ("rdi", "rsi")
    seed = {r0: 20, r1: 5}
    held_out = [
        {r0: 100, r1: 1},   # a > b
        {r0: 42, r1: 42},   # a == b
        {r0: 7, r1: 99},    # a < b
        {r0: 0, r1: 0},     # a == b boundary
        {r0: 1, r1: 0},     # a > b boundary
        {r0: 0, r1: 1},     # a < b boundary
    ]
    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        vm_sym = sym_for(call, "vm3_execute")
        dev = call(
            "zeus_deobf",
            {
                "action": "devirt",
                "location": vm_sym,
                "regs": seed,
                "auto_explore": True,
                "max_paths": 8,
                "verify_inputs": held_out,
            },
        )
        assert dev["unlifted_steps"] == 0, (tag, dev)
        assert dev["all_equivalent"] is True, (tag, dev)
        assert dev["explored_paths"] >= 3, (tag, dev)
        assert len(dev["equivalence_checks"]) >= 9, (tag, dev["equivalence_checks"])
        for chk in dev["equivalence_checks"]:
            a_val = chk["input_regs"][r0]
            b_val = chk["input_regs"][r1]
            exp = expected_vm3(a_val, b_val)
            assert chk["matched"] is True and chk["original_return"] == exp and chk["devirt_return"] == exp, (
                tag,
                chk,
                exp,
            )
        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        listed = call2("zeus_deobf", {"action": "trace_list"})
        assert listed["traces_count"] >= 3, (tag, listed)
        assert listed["deobf_overlays_count"] >= 1, (tag, listed)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m14-5-") as td:
        tmp = Path(td)

        # 1. Build XOR CFF targets
        cff_src = tmp / "xor_cff.c"
        cff_src.write_text(XOR_CFF_C)
        cff_arm64 = tmp / "xor_cff_arm64"
        cff_x64 = tmp / "xor_cff_x64"
        run(["xcrun", "clang", "-arch", "arm64", "-O2", str(cff_src), "-o", str(cff_arm64)])
        run(
            [LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-fuse-ld=lld", "-nostdlib", "-O2", "-e", "main", str(cff_src), "-o", str(cff_x64)],
            env=LLVM_ENV,
        )

        check_mba_hardening(zeus, cff_arm64)
        check_xor_cff(zeus, cff_arm64, True, "xor_cff_arm64_O2")
        check_xor_cff(zeus, cff_x64, False, "xor_cff_x64_elf_O2")

        # 2. Build 3-way VM targets and verify single-seed concolic auto_explore + 6 unseen verify_inputs
        vm3_src = tmp / "vm3.c"
        vm3_src.write_text(make_3way_vm_c(encode_3way_vm_bytecode()))
        vm3_arm64 = tmp / "vm3_arm64"
        vm3_x64 = tmp / "vm3_x64"
        run(["xcrun", "clang", "-arch", "arm64", "-O2", str(vm3_src), "-o", str(vm3_arm64)])
        run(
            [LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-fuse-ld=lld", "-nostdlib", "-O2", "-e", "main", str(vm3_src), "-o", str(vm3_x64)],
            env=LLVM_ENV,
        )
        check_vm3_concolic(zeus, vm3_arm64, True, tmp / "vm3_arm64.zeusdb", "vm3_arm64_O2")
        check_vm3_concolic(zeus, vm3_x64, False, tmp / "vm3_x64.zeusdb", "vm3_x64_elf_O2")

        # 3. SSE2 -O2 auto-vectorized 2-stage SMC packer with entropy telemetry + .zeusdb parity
        (tmp / "s2_oep.c").write_text(SSE2_OEP_C)
        (tmp / "s2_st2.c").write_text(SSE2_STAGE2_C)
        run([LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-O2", "-fno-stack-protector", "-c", str(tmp / "s2_oep.c"), "-o", str(tmp / "s2_oep.o")], env=LLVM_ENV)
        run([LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-O2", "-fno-stack-protector", "-c", str(tmp / "s2_st2.c"), "-o", str(tmp / "s2_st2.o")], env=LLVM_ENV)
        s2_bytes = extract_text_elf(tmp / "s2_st2.o")
        oep_bytes = extract_text_elf(tmp / "s2_oep.o")
        s2_padded = s2_bytes + b"\x90" * max(0, 96 - len(s2_bytes))
        s2_arr = ", ".join(str(b ^ 0xA5) for b in s2_padded)
        oep_arr = ", ".join(str(b ^ 0x5A) for b in oep_bytes)
        (tmp / "pack_sse2.c").write_text(
            f"""
#include <stdint.h>
static const uint8_t ENC_STAGE2[{len(s2_padded)}] = {{ {s2_arr} }};
static const uint8_t ENC_OEP[{len(oep_bytes)}] = {{ {oep_arr} }};
__attribute__((section(".data"), aligned(16))) uint8_t S2_BUF[4096] = {{ 0 }};
__attribute__((section(".data"), aligned(16))) uint8_t OEP_BUF[4096] = {{ 0 }};
typedef uint64_t (*st2_t)(const uint8_t *, uint32_t, uint8_t *, uint8_t, uint64_t);
__attribute__((noinline))
uint64_t unpack_sse2(uint64_t x) {{
    for (uint32_t i = 0; i < {len(s2_padded)}U; i++) S2_BUF[i] = ENC_STAGE2[i] ^ 0xA5U;
    return ((st2_t)S2_BUF)(ENC_OEP, {len(oep_bytes)}U, OEP_BUF, 0x5AU, x);
}}
int main(void) {{ return (int)(unpack_sse2(10ULL) & 0x7fULL); }}
"""
        )
        run([LLVM_CLANG, "--target=x86_64-unknown-linux-gnu", "-fuse-ld=lld", "-nostdlib", "-O2", "-e", "main", str(tmp / "pack_sse2.c"), "-o", str(tmp / "pack_sse2_elf")], env=LLVM_ENV)
        sse2_db = tmp / "pack_sse2.zeusdb"
        rebuilt_sse2 = tmp / "rebuilt_sse2_elf"
        with mcp([str(zeus), "--mcp", str(tmp / "pack_sse2_elf")]) as (call, _):
            unp = call(
                "zeus_deobf",
                {
                    "action": "unpack",
                    "location": sym_for(call, "unpack_sse2"),
                    "regs": {"rdi": 10},
                    "output": str(rebuilt_sse2),
                    "mount": True,
                },
            )
            assert unp["unlifted_steps"] == 0, unp
            assert unp["return_value"] == ((10 * 7) ^ 0x42), unp
            assert unp["stages"] >= 2, unp
            assert unp["pre_unpack_entropy"] >= 0.0 and unp["post_unpack_entropy"] > 0.0, unp
            oep_loc = unp.get("mounted_oep") or unp["oep"]
            ssa = call("zeus_decompile_ssa", {"location": oep_loc})
            text = "\n".join(line["text"] for line in ssa["lines"])
            assert "42" in text.lower() or "66" in text, text
            call("zeus_workspace", {"action": "save_project", "output": str(sse2_db)})

        with mcp([str(zeus), "--mcp", "--project", str(sse2_db)]) as (call2, _):
            ssa2 = call2("zeus_decompile_ssa", {"location": oep_loc})
            assert ssa2["lines"] == ssa["lines"]

    print(
        f"[PASS] M14.5 SOTA Hardening (5-var/sub-expr/poly MBA, XOR-CFF, single-seed 3-path concolic VM + 6 unseen verify_inputs, -O2 SSE2 SMC + entropy) verified in {time.time() - t0:.2f}s"
    )


if __name__ == "__main__":
    main()
