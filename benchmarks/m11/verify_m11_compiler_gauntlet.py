"""M11.5 Real Clang -O2 Compiler Gauntlet across 6 cross-compiled ELF architectures.

Compiles a non-trivial C workload (struct loads/stores, switch/jump table, loops, rotates,
division by constant 3 -> high-multiply magic, and helper calls) natively for host oracle
ground truth and cross-compiles it with Clang -O2 + ld.lld for:
  ppc32, ppc64 (ELF .opd descriptors), mips32_be, mips32_le, sparc32_be, bpfel.
Verifies zero unlifted SSA statements, zero unlifted emulation steps, exact direct/indexed
.zeusdb parity, and bit-exact return value + mutated struct memory across 3 test vectors each.
"""

import argparse
import ctypes
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

CLANG = Path("/opt/homebrew/opt/llvm/bin/clang")
LD_LLD = Path("/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin/ld.lld")
LLD_DYLD = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib:/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"

GAUNTLET_C = r"""
#include <stdint.h>

typedef struct {
    uint32_t tag;
    int32_t acc;
    uint16_t flags;
    uint8_t step;
} State;

__attribute__((noinline))
uint32_t mix_step(uint32_t x, uint32_t k) {
    uint32_t r = ((x << 5) | (x >> 27)) ^ (k * 0x9E37u);
    return (r + (x / 3u)) ^ (r >> 7);
}

uint32_t gauntlet_eval(State *st, uint32_t n) {
    uint32_t acc = st->tag;
    for (uint32_t i = 0; i < n; ++i) {
        switch ((acc ^ i) & 3u) {
            case 0: acc = mix_step(acc, i + 1u); break;
            case 1: acc += (uint32_t)(st->acc >> 2) + st->flags; break;
            case 2: acc ^= (acc << 3) - (uint32_t)st->step; break;
            default: acc = (acc * 7u) + (i * 13u); break;
        }
    }
    st->acc = (int32_t)acc;
    return acc;
}
"""

HOST_DRIVER_C = r"""
#include <stdio.h>
#include <stdint.h>
typedef struct { uint32_t tag; int32_t acc; uint16_t flags; uint8_t step; } State;
uint32_t gauntlet_eval(State *st, uint32_t n);
int main(void) {
    State cases[3] = {
        { 0x12345678u, -400, 0x002Au, 9u },
        { 0x12345678u, -400, 0x002Au, 9u },
        { 0xDEADBEEFu, -1024, 0x1337u, 7u },
    };
    uint32_t ns[3] = { 0u, 5u, 12u };
    for (int i = 0; i < 3; ++i) {
        uint32_t ret = gauntlet_eval(&cases[i], ns[i]);
        printf("%u %d\n", ret, cases[i].acc);
    }
    return 0;
}
"""

VECTORS = [
    (0x12345678, -400, 0x002A, 9, 0),
    (0x12345678, -400, 0x002A, 9, 5),
    (0xDEADBEEF, -1024, 0x1337, 7, 12),
]

TARGETS = [
    # (name, triple, link_mode, endian, arg0, arg1, ret_reg, mask32)
    ("ppc32", "powerpc-unknown-linux-gnu", "lld", ">", "r3", "r4", "r3", True),
    ("ppc64", "powerpc64-unknown-linux-gnu", "lld", ">", "r3", "r4", "r3", True),
    ("mips32_be", "mips-unknown-linux-gnu", "lld", ">", "$a0", "$a1", "$v0", True),
    ("mips32_le", "mipsel-unknown-linux-gnu", "lld", "<", "$a0", "$a1", "$v0", True),
    ("sparc32_be", "sparc-unknown-linux-gnu", "obj", ">", "o0", "o1", "o0", True),
    ("bpfel", "bpfel-unknown-none", "obj", "<", "r1", "r2", "r0", True),
]


def host_ground_truth(out: Path) -> list[tuple[int, int]]:
    c_src = out / "gauntlet.c"
    drv_src = out / "host_drv.c"
    exe = out / "host_oracle"
    c_src.write_text(GAUNTLET_C)
    drv_src.write_text(HOST_DRIVER_C)
    subprocess.run(["clang", "-O2", str(c_src), str(drv_src), "-o", str(exe)], check=True)
    res = subprocess.check_output([str(exe)], text=True)
    truth = []
    for line in res.strip().splitlines():
        r_s, a_s = line.split()
        truth.append((int(r_s), int(a_s) & 0xFFFF_FFFF))
    assert len(truth) == len(VECTORS)
    return truth


def compile_target(out: Path, name: str, triple: str, link_mode: str) -> Path:
    obj = out / f"{name}.o"
    cmd = [
        str(CLANG),
        f"--target={triple}",
        "-O2",
        "-fno-pic",
        "-fno-stack-protector",
        "-c",
        str(out / "gauntlet.c"),
        "-o",
        str(obj),
    ]
    subprocess.run(cmd, check=True)
    if link_mode == "obj":
        assert obj.stat().st_size < 65_536
        return obj
    elf = out / f"{name}.elf"
    env = dict(os.environ)
    env["DYLD_LIBRARY_PATH"] = LLD_DYLD
    subprocess.run(
        [str(LD_LLD), "-e", "gauntlet_eval", str(obj), "-o", str(elf)],
        check=True,
        env=env,
    )
    assert elf.stat().st_size < 65_536
    return elf


def verify_target(zeus: Path, binary: Path, spec, truth: list[tuple[int, int]]) -> int:
    name, _triple, _link, endian, arg0, arg1, ret_reg, mask32 = spec
    state_va = 0x2000_0000
    with tempfile.TemporaryDirectory(prefix=f"hoz-m11-5-{name}-") as root:
        index = Path(root) / f"{name}.zeusdb"
        subprocess.run([str(zeus), "index", "--output", str(index), str(binary)], check=True, stdout=subprocess.DEVNULL)

        results = {}
        for mode, args in (("direct", [str(binary)]), ("indexed", ["--project", str(index)])):
            with mcp([str(zeus), "--mcp", *args]) as (call, _):
                dec_main = call("zeus_decompile_ssa", {"location": "gauntlet_eval", "hir_page": {"limit": 64}})
                txt_main = "\n".join(line["text"] for line in dec_main["lines"])
                assert "unlifted(" not in txt_main, f"{name} {mode} gauntlet_eval unlifted:\n{txt_main}"

                dec_sub = call("zeus_decompile_ssa", {"location": "mix_step", "hir_page": {"limit": 64}})
                txt_sub = "\n".join(line["text"] for line in dec_sub["lines"])
                assert "unlifted(" not in txt_sub, f"{name} {mode} mix_step unlifted:\n{txt_sub}"

                for vec_idx, ((tag, acc, flags, step, n), (exp_ret, exp_acc)) in enumerate(zip(VECTORS, truth)):
                    state_bytes = struct.pack(f"{endian}IiHBx", tag, acc, flags, step)
                    emu = call("zeus_emulate", {
                        "location": "gauntlet_eval",
                        "registers": {arg0: hex(state_va), arg1: hex(n)},
                        "memory": [{"address": hex(state_va), "hex": state_bytes.hex()}],
                        "max_steps": 50_000,
                        "write_page": {"limit": 64},
                    })
                    assert emu["unlifted_steps"] == 0, f"{name} {mode} vec {vec_idx}: {emu}"
                    got = int(emu["registers"][ret_reg])
                    if mask32:
                        got &= 0xFFFF_FFFF
                    assert got == exp_ret, (
                        f"{name} {mode} vec {vec_idx} ret mismatch: got 0x{got:x} expected 0x{exp_ret:x}\n{emu}"
                    )
                    # Verify written State.acc at state_va + 4
                    exp_acc_bytes = struct.pack(f"{endian}I", exp_acc)
                    written_acc = None
                    for w in emu.get("written_ranges", {}).get("items", []):
                        addr = int(w["address"], 16)
                        data = bytes.fromhex(w["hex"])
                        if addr <= state_va + 4 and addr + len(data) >= state_va + 8:
                            off = (state_va + 4) - addr
                            written_acc = data[off:off + 4]
                            break
                    assert written_acc == exp_acc_bytes, (
                        f"{name} {mode} vec {vec_idx} st->acc memory mismatch: {written_acc} != {exp_acc_bytes}"
                    )
                results[mode] = (txt_main, txt_sub)
                print(f"{name} {mode}: 5 checks passed (2x SSA + 3x -O2 emulate)")
        assert results["direct"] == results["indexed"], f"{name} direct != indexed SSA parity"
        return 10


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve(strict=True)

    total = 0
    with tempfile.TemporaryDirectory(prefix="hoz-m11-5-gauntlet-") as d:
        out = Path(d)
        truth = host_ground_truth(out)
        for spec in TARGETS:
            binary = compile_target(out, spec[0], spec[1], spec[2])
            total += verify_target(zeus, binary, spec, truth)

    print(f"M11.5 Clang -O2 multi-ISA compiler gauntlet PASSED: {total} total checks verified (direct + indexed .zeusdb, unlifted_steps == 0)")


if __name__ == "__main__":
    main()
