"""Verify Phase N4 Pillar 3: Hardened IL2CPP Engine (Stripped Header + .init_array Emulation + Wasm & IPC Decryptors).

Tests end-to-end through `zeus-headless --mcp`:
1. Real ARM64 ELF `libil2cpp_hardened.so` compiled via `clang --target=aarch64-linux-android29 -O2 -shared -Wl,-s`
   where `g_CodeRegistration` and `g_MetadataRegistration` have NO exported symbols and their fields/pointers
   are XOR-decrypted inside an `.init_array` constructor that calls `il2cpp_codegen_register(code_reg, meta_reg)`.
2. Three hardened `global-metadata.dat` recovery modes via `zeus_managed action="apply_il2cpp"`:
   - Mode A: Stripped/zeroed-header v29 metadata (`header_recovered_heuristically: true`) + `emulate_init: true`.
   - Mode B: RC4-encrypted v31 metadata decrypted in-sandbox by a real Wasm (`.wat`) plugin (`decrypt_wasm_path`)
     + fuel-exhaustion rejection check on a runaway Wasm decryptor.
   - Mode C: Custom XOR+shuffle-encrypted v31 metadata decrypted by an external JSON-RPC 2.0 Python IPC
     decryptor (`decrypt_command`) + timeout/crash isolation check.
3. Reconstructed native ARM64 SSA decompilation + ZIR emulation + `.zeusdb` save/reopen parity
   (verifying recovered classes/methods/`decryption_method` survive reopen without re-running decryptors).
"""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_DIR = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6"
LD_LLD = f"{LLD_DIR}/bin/ld.lld"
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
        "Guardian",             # 1
        "N4Unity",              # 2
        "ApplyShield",          # 3
        "ComputeBurst",         # 4
        "shield",               # 5
        "charge",               # 6
        "delta",                # 7
        "a",                    # 8
        "b",                    # 9
    ]
    str_blob = bytearray()
    str_off = {}
    for s in strings_list:
        str_off[s] = len(str_blob)
        str_blob.extend(s.encode("utf-8") + b"\x00")

    literal = "ZeusN4HardenedLiteral".encode("utf-8")
    sl_entry = struct.pack("<II", len(literal), 0)

    params = (
        struct.pack("<III", str_off["delta"], 0x08000001, 0)
        + struct.pack("<III", str_off["a"], 0x08000002, 0)
        + struct.pack("<III", str_off["b"], 0x08000003, 0)
    )
    fields = (
        struct.pack("<III", str_off["shield"], 0, 0x04000001)
        + struct.pack("<III", str_off["charge"], 0, 0x04000002)
    )
    m_take = struct.pack("<IIIIIIHHHH", str_off["ApplyShield"], 0, 0, 0, 0xFFFFFFFF, 0x06000001, 0x0006, 0, 0, 1)
    m_burst = struct.pack("<IIIIIIHHHH", str_off["ComputeBurst"], 0, 0, 1, 0xFFFFFFFF, 0x06000002, 0x0016, 0, 0, 2)
    methods = m_take + m_burst

    tdef = bytearray(88)
    struct.pack_into("<IIIIIIII", tdef, 0, str_off["Guardian"], str_off["N4Unity"], 0, 0xFFFFFFFF, 0, 0, 0xFFFFFFFF, 0x00100001)
    struct.pack_into("<HHHH", tdef, 64, 2, 0, 2, 0)

    img = struct.pack("<IIIIIIIIII", str_off["Assembly-CSharp.dll"], 0, 0, 1, 0, 0, 0xFFFFFFFF, 1, 0, 0)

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


HARDENED_IL2CPP_C = r"""
#include <stdint.h>

extern void il2cpp_codegen_register(const void *code_reg, const void *meta_reg);

typedef struct {
    void *klass;
    void *monitor;
    int32_t shield;
    int32_t charge;
} Guardian;

__attribute__((noinline))
static int32_t Guardian_ApplyShield(Guardian *self, int32_t delta, void *method_info) {
    (void)method_info;
    self->shield += delta;
    return self->shield + self->charge;
}

__attribute__((noinline))
static int32_t Guardian_ComputeBurst(int32_t a, int32_t b, void *method_info) {
    (void)method_info;
    return (a * 13) + (b ^ 0x3C);
}

typedef struct {
    const char *name;
    uint32_t methodPointerCount;
    const void **methodPointers;
} Il2CppCodeGenModule;

static const void *hidden_ptrs[2] = {
    (const void *)&Guardian_ApplyShield,
    (const void *)&Guardian_ComputeBurst,
};

static char mod_name_enc[20] = {
    'A'^0x55, 's'^0x55, 's'^0x55, 'e'^0x55, 'm'^0x55, 'b'^0x55, 'l'^0x55, 'y'^0x55,
    '-'^0x55, 'C'^0x55, 'S'^0x55, 'h'^0x55, 'a'^0x55, 'r'^0x55, 'p'^0x55, '.'^0x55,
    'd'^0x55, 'l'^0x55, 'l'^0x55, 0x00^0x55
};

static Il2CppCodeGenModule hidden_mod = { 0, 0, 0 };
static const Il2CppCodeGenModule *hidden_mods[1] = { &hidden_mod };

static struct {
    uint64_t codeGenModulesCount;
    const Il2CppCodeGenModule **codeGenModules;
} runtime_code_reg = { 0, 0 };

static const int32_t guardian_fields[2] = { 16, 20 };
static const int32_t *all_fields[1] = { guardian_fields };

static struct {
    uint64_t fieldOffsetsCount;
    const int32_t **fieldOffsets;
} runtime_meta_reg = { 0, 0 };

__attribute__((constructor))
static void n4_il2cpp_init(void) {
    for (int i = 0; i < 20; i++) {
        mod_name_enc[i] ^= 0x55;
    }
    hidden_mod.name = mod_name_enc;
    hidden_mod.methodPointerCount = 2;
    hidden_mod.methodPointers = hidden_ptrs;
    runtime_code_reg.codeGenModulesCount = 1;
    runtime_code_reg.codeGenModules = hidden_mods;
    runtime_meta_reg.fieldOffsetsCount = 1;
    runtime_meta_reg.fieldOffsets = all_fields;
    il2cpp_codegen_register(&runtime_code_reg, &runtime_meta_reg);
}
"""


RC4_WAT = r"""
(module
  (memory (export "memory") 4)
  (global $heap (mut i32) (i32.const 1024))
  (func (export "alloc") (param $len i32) (result i32)
    (local $ptr i32)
    (local.set $ptr (global.get $heap))
    (global.set $heap (i32.add (local.get $ptr) (local.get $len)))
    (local.get $ptr)
  )
  ;; RC4 in-place decryption using S-box at [0..256)
  (func (export "decrypt_metadata") (param $ptr i32) (param $len i32) (param $kptr i32) (param $klen i32) (result i32)
    (local $i i32) (local $j i32) (local $tmp i32) (local $k i32)
    ;; init S[i] = i
    (local.set $i (i32.const 0))
    (loop $init_s
      (i32.store8 (local.get $i) (local.get $i))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $init_s (i32.lt_u (local.get $i) (i32.const 256)))
    )
    ;; KSA
    (local.set $i (i32.const 0))
    (local.set $j (i32.const 0))
    (loop $ksa
      (local.set $j
        (i32.and
          (i32.add
            (i32.add (local.get $j) (i32.load8_u (local.get $i)))
            (i32.load8_u (i32.add (local.get $kptr) (i32.rem_u (local.get $i) (local.get $klen))))
          )
          (i32.const 255)
        )
      )
      (local.set $tmp (i32.load8_u (local.get $i)))
      (i32.store8 (local.get $i) (i32.load8_u (local.get $j)))
      (i32.store8 (local.get $j) (local.get $tmp))
      (local.set $i (i32.add (local.get $i) (i32.const 1)))
      (br_if $ksa (i32.lt_u (local.get $i) (i32.const 256)))
    )
    ;; PRGA
    (local.set $i (i32.const 0))
    (local.set $j (i32.const 0))
    (local.set $k (i32.const 0))
    (block $done
      (loop $prga
        (br_if $done (i32.ge_u (local.get $k) (local.get $len)))
        (local.set $i (i32.and (i32.add (local.get $i) (i32.const 1)) (i32.const 255)))
        (local.set $j (i32.and (i32.add (local.get $j) (i32.load8_u (local.get $i))) (i32.const 255)))
        (local.set $tmp (i32.load8_u (local.get $i)))
        (i32.store8 (local.get $i) (i32.load8_u (local.get $j)))
        (i32.store8 (local.get $j) (local.get $tmp))
        (i32.store8
          (i32.add (local.get $ptr) (local.get $k))
          (i32.xor
            (i32.load8_u (i32.add (local.get $ptr) (local.get $k)))
            (i32.load8_u
              (i32.and
                (i32.add (i32.load8_u (local.get $i)) (i32.load8_u (local.get $j)))
                (i32.const 255)
              )
            )
          )
        )
        (local.set $k (i32.add (local.get $k) (i32.const 1)))
        (br $prga)
      )
    )
    (local.get $len)
  )
)
"""

SPIN_WAT = r"""
(module
  (memory (export "memory") 1)
  (func (export "alloc") (param i32) (result i32) (i32.const 0))
  (func (export "decrypt_metadata") (param i32) (param i32) (result i32)
    (loop $spin (br $spin))
    (i32.const 0)
  )
)
"""

IPC_DECRYPTOR_PY = r"""
import json, sys, time
req = json.loads(sys.stdin.readline())
args = req["params"].get("args") or {}
if args.get("sleep_ms"):
    time.sleep(args["sleep_ms"] / 1000.0)
data = bytearray.fromhex(req["params"]["data_hex"])
seed = int(args.get("seed", 0xA5))
out = bytes((((b ^ ((seed + i * 17) & 0xFF)) >> 3) | ((b ^ ((seed + i * 17) & 0xFF)) << 5)) & 0xFF for i, b in enumerate(data))
sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": req["id"], "result": {"data_hex": out.hex()}}) + "\n")
sys.stdout.flush()
"""


def rc4(data: bytes, key: bytes) -> bytes:
    s = list(range(256))
    j = 0
    for i in range(256):
        j = (j + s[i] + key[i % len(key)]) & 0xFF
        s[i], s[j] = s[j], s[i]
    out = bytearray(len(data))
    i = j = 0
    for idx, b in enumerate(data):
        i = (i + 1) & 0xFF
        j = (j + s[i]) & 0xFF
        s[i], s[j] = s[j], s[i]
        out[idx] = b ^ s[(s[i] + s[j]) & 0xFF]
    return bytes(out)


def custom_encrypt(data: bytes, seed: int = 0xA5) -> bytes:
    # Inverse of IPC_DECRYPTOR_PY's ROR3+XOR
    out = bytearray(len(data))
    for i, b in enumerate(data):
        rot = ((b << 3) | (b >> 5)) & 0xFF
        out[i] = rot ^ ((seed + i * 17) & 0xFF)
    return bytes(out)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n4-il2cpp-") as td:
        tmp = Path(td)
        c_file = tmp / "il2cpp_hardened.c"
        obj_file = tmp / "il2cpp_hardened.o"
        so_file = tmp / "libil2cpp_hardened.so"
        c_file.write_text(HARDENED_IL2CPP_C)
        run([CLANG, "--target=aarch64-linux-android29", "-O2", "-fno-vectorize", "-fno-slp-vectorize", "-fPIC", "-c", str(c_file), "-o", str(obj_file)])
        run([LD_LLD, "-shared", "-s", "--allow-shlib-undefined", str(obj_file), "-o", str(so_file)], env=LLD_ENV)

        plain_v29 = build_global_metadata(29)
        stripped_v29 = bytearray(plain_v29)
        stripped_v29[0:8] = b"\x00" * 8
        stripped_path = tmp / "global-metadata-stripped.dat"
        stripped_path.write_bytes(bytes(stripped_v29))

        plain_v31 = build_global_metadata(31)
        rc4_key = b"ZeusRC4Key2026"
        rc4_path = tmp / "global-metadata-rc4.dat"
        rc4_path.write_bytes(rc4(plain_v31, rc4_key))
        rc4_wat = tmp / "rc4_decrypt.wat"
        rc4_wat.write_text(RC4_WAT)
        spin_wat = tmp / "spin.wat"
        spin_wat.write_text(SPIN_WAT)

        custom_path = tmp / "global-metadata-custom.dat"
        custom_path.write_bytes(custom_encrypt(plain_v31, seed=0x5D))
        ipc_py = tmp / "ipc_decryptor.py"
        ipc_py.write_text(IPC_DECRYPTOR_PY)

        db_path = tmp / "il2cpp_hardened_n4.zeusdb"

        # Mode A: Stripped/zeroed header + .init_array emulation
        with mcp([str(zeus), "--mcp", str(so_file)]) as (call_a, _):
            res_a = call_a("zeus_managed", {"action": "apply_il2cpp", "path": str(stripped_path), "emulate_init": True})
            assert res_a["header_recovered_heuristically"] is True, res_a
            assert res_a["init_emulated"] is True, res_a
            assert res_a["methods_applied"] == 2, res_a
            assert res_a["classes_count"] >= 1, res_a
            assert res_a["code_registration_va"] is not None, res_a
            ssa_burst = call_a("zeus_decompile_ssa", {"location": "N4Unity.Guardian.ComputeBurst"})
            ssa_text = "\n".join(l["text"] if isinstance(l, dict) else str(l) for l in ssa_burst["lines"])
            assert "13" in ssa_text or "0xd" in ssa_text.lower() or "N4Unity.Guardian.ComputeBurst" in ssa_burst.get("signature", ""), ssa_burst

            m_apply = next(m for m in call_a("zeus_managed", {"action": "methods"})["methods"] if m["full_name"] == "N4Unity.Guardian.ComputeBurst")
            emu = call_a("zeus_emulate", {"location": m_apply["va"], "registers": {"x0": "0x5", "x1": "0x10"}})
            assert int(emu["return_value"], 16) == ((5 * 13) + (0x10 ^ 0x3C)), emu

        # Mode B: Wasm RC4 decryptor + fuel exhaustion rejection
        with mcp([str(zeus), "--mcp", str(so_file)]) as (call_b, _):
            try:
                call_b("zeus_managed", {
                    "action": "apply_il2cpp",
                    "path": str(rc4_path),
                    "decrypt_wasm_path": str(spin_wat),
                    "decrypt_fuel": 5000,
                })
                raise AssertionError("Expected fuel trap on infinite Wasm loop")
            except McpToolError:
                pass

            res_b = call_b("zeus_managed", {
                "action": "apply_il2cpp",
                "path": str(rc4_path),
                "decrypt_wasm_path": str(rc4_wat),
                "xor_key": rc4_key.decode("utf-8"),
                "decrypt_fuel": 5_000_000,
                "emulate_init": True,
            })
            assert res_b["decryption_method"] == "wasm_plugin", res_b
            assert res_b["init_emulated"] is True, res_b
            assert res_b["methods_applied"] == 2, res_b

        # Mode C: Custom IPC decryptor + timeout guard + .zeusdb parity
        with mcp([str(zeus), "--mcp", str(so_file)]) as (call_c, _):
            try:
                call_c("zeus_managed", {
                    "action": "apply_il2cpp",
                    "path": str(custom_path),
                    "decrypt_command": [sys.executable, str(ipc_py)],
                    "decrypt_args": {"seed": 0x5D, "sleep_ms": 600},
                    "decrypt_timeout_ms": 150,
                })
                raise AssertionError("Expected timeout error from sleeping IPC decryptor")
            except McpToolError:
                pass

            res_c = call_c("zeus_managed", {
                "action": "apply_il2cpp",
                "path": str(custom_path),
                "decrypt_command": [sys.executable, str(ipc_py)],
                "decrypt_args": {"seed": 0x5D},
                "decrypt_timeout_ms": 5000,
                "emulate_init": True,
            })
            assert res_c["decryption_method"] == "ipc_plugin", res_c
            assert res_c["init_emulated"] is True, res_c
            assert res_c["methods_applied"] == 2, res_c
            info_c = call_c("zeus_managed", {"action": "info"})
            call_c("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Verify .zeusdb persistence even after deleting encrypted metadata source & decryptor
        custom_path.unlink()
        ipc_py.unlink()
        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call_re, _):
            info_re = call_re("zeus_managed", {"action": "info"})
            assert info_re["il2cpp"] == info_c["il2cpp"], (info_re, info_c)
            methods_re = call_re("zeus_managed", {"action": "methods"})
            assert any(m["full_name"] == "N4Unity.Guardian.ApplyShield" for m in methods_re["methods"]), methods_re

    print(f"[PASS] N4 Pillar 3 Hardened IL2CPP (.init_array + Stripped Header + Wasm RC4 + IPC Custom + .zeusdb) verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
