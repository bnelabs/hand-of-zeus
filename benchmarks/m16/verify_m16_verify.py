"""Verify Phase M16 Pillar 3: Closed-loop autonomous verification, fail-closed rollback, ZIR+SMT/Z3, and SHA-256 evidence chains."""

import argparse
import copy
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


TARGET_C = r"""
#include <stdint.h>
#include <stddef.h>

typedef struct {
    uint32_t magic;
    uint32_t len;
} Packet;

__attribute__((noinline))
uint64_t sub_decrypt(uint8_t *buf, size_t n) {
    for (size_t i = 0; i < n; i++) {
        buf[i] = (uint8_t)(buf[i] ^ 0x5Au);
    }
    return (uint64_t)buf[0];
}

__attribute__((noinline))
uint64_t sub_opaque_mba(uint64_t x, uint64_t y) {
    uint64_t sum = (x ^ y) + 2u * (x & y);
    if (((x * (x + 1u)) & 1u) == 0u) {
        return sum + 7u;
    }
    return sum ^ 0xdeadbeefULL;
}

__attribute__((noinline))
uint32_t sub_packet_sum(const Packet *p) {
    return p->magic + p->len;
}

int main(void) {
    uint8_t b[4] = { 0x10, 0x11, 0x12, 0x5a };
    Packet p = { 0x41424344u, 12u };
    return (int)((sub_decrypt(b, 4) + sub_opaque_mba(3, 5) + sub_packet_sum(&p)) & 0x7fu);
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_m16_verify_") as tmp:
        tmp_dir = Path(tmp)
        src_c = tmp_dir / "target.c"
        bin_path = tmp_dir / "target"
        src_c.write_text(TARGET_C)
        subprocess.run(
            ["xcrun", "clang", "-O1", "-arch", "arm64", str(src_c), "-o", str(bin_path)],
            check=True,
        )

        secret = b"ZEUS_M16_VERIFIED_CFG\x00"
        cipher_hex = bytes(b ^ 0x5A for b in secret).hex()
        # Packet { magic = 0x41424344, len = 12 } -> little endian
        packet_hex = (0x41424344).to_bytes(4, "little").hex() + (12).to_bytes(4, "little").hex()

        db_path = tmp_dir / "verified.zeusdb"
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            ov = call("zeus_overview", {})
            sha = call("zeus_workspace", {"action": "list"})["images"][0]["sha256"]

            # 1. Autonomous decrypt_buffer via bounded ZIR emulation
            dec_h = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "decrypt_buffer",
                "location": "_sub_decrypt",
                "function_name": "decrypt_config",
                "regs": {"x0": "0x700000", "x1": len(secret)},
                "memory": [{"address": "0x700000", "hex": cipher_hex}],
                "output_address": "0x700000",
                "output_len": len(secret),
                "expected_substring": "ZEUS_M16_VERIFIED_CFG",
                "max_steps": 50000,
            })
            assert dec_h["status"] == "verified", dec_h
            assert dec_h["committed"] is True
            assert dec_h["entry"]["outputs"]["unlifted_steps"] == 0
            assert dec_h["entry"]["witness"] == "ZEUS_M16_VERIFIED_CFG"

            # Decompilation immediately reflects verified decryption & rename
            ssa_dec = call("zeus_decompile_ssa", {"location": "decrypt_config"})
            assert "ZEUS_M16_VERIFIED_CFG" in ssa_dec["lines"][0]["text"], ssa_dec["lines"][0]

            # 2. Autonomous opaque_predicate & mba_equivalence (pure-Rust + external Z3)
            op_h = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "opaque_predicate",
                "location": "_sub_opaque_mba",
                "expr": "((x * (x + 1)) & 1) == 0",
                "width_bits": 64,
                "expected_result": "always_true",
                "smt_solver": "/opt/homebrew/bin/z3",
            })
            assert op_h["status"] == "verified", op_h
            assert op_h["committed"] is True

            mba_h = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "mba_equivalence",
                "location": "_sub_opaque_mba",
                "expr": "(x ^ y) + 2 * (x & y)",
                "candidate_expr": "x + y",
                "width_bits": 64,
                "smt_solver": "/opt/homebrew/bin/z3",
            })
            assert mba_h["status"] == "verified", mba_h
            assert mba_h["committed"] is True

            # 3. Fail-closed negative tests (must NOT commit or mutate!)
            bad_pred = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "opaque_predicate",
                "location": "_sub_opaque_mba",
                "expr": "x + 1 == x",
                "width_bits": 32,
                "expected_result": "always_true",
            })
            assert bad_pred["status"] == "refuted" and bad_pred["committed"] is False, bad_pred

            bad_dec = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "decrypt_buffer",
                "location": "decrypt_config",
                "function_name": "SHOULD_NOT_RENAME",
                "regs": {"x0": "0x700000", "x1": len(secret)},
                "memory": [{"address": "0x700000", "hex": cipher_hex}],
                "output_address": "0x700000",
                "output_len": len(secret),
                "expected_substring": "WRONG_SECRET_TEXT",
            })
            assert bad_dec["status"] == "refuted" and bad_dec["committed"] is False, bad_dec
            # Verify original symbol was NOT overwritten
            assert call("zeus_list", {"kind": "functions", "query": "SHOULD_NOT_RENAME"})["items"] == []

            bad_proto = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "function_prototype",
                "location": "_sub_packet_sum",
                "c_header": "this is not valid C syntax ;;;;",
            })
            assert bad_proto["status"] == "refuted" and bad_proto["committed"] is False

            # 4. Valid function_prototype with concrete emulator test_inputs -> updates types & decompiler
            good_proto = call("zeus_verify", {
                "action": "hypothesize",
                "kind": "function_prototype",
                "location": "_sub_packet_sum",
                "function_name": "packet_sum",
                "c_header": "struct Packet { uint32_t magic; uint32_t len; }; uint32_t packet_sum(struct Packet *p);",
                "test_inputs": [{
                    "regs": {"x0": "0x710000"},
                    "memory": [{"address": "0x710000", "hex": packet_hex}],
                    "expected_return": 0x41424344 + 12,
                }],
            })
            assert good_proto["status"] == "verified" and good_proto["committed"] is True, good_proto
            ssa_pkt_before = call("zeus_decompile_ssa", {"location": "packet_sum"})
            assert "Packet" in (ssa_pkt_before.get("signature") or "") or any(
                "magic" in l["text"] or "len" in l["text"] for l in ssa_pkt_before["lines"]
            ), ssa_pkt_before

            # 5. Chain verification + SARIF/Markdown reports + tamper/sample/revision detection + .zeusdb parity
            ev_before = call("zeus_verify", {"action": "list_evidence"})
            assert ev_before["valid"] is True and ev_before["entry_count"] == 7

            sarif = call("zeus_verify", {"action": "export_report", "format": "sarif"})["report"]
            assert sarif["runs"][0]["properties"]["evidence_chain"]["valid"] is True
            md = call("zeus_verify", {"action": "export_report", "format": "markdown"})["markdown"]
            assert "Autonomous Cryptographic Evidence Chain" in md

            # Tamper detection: flip 1 char in claim
            chain_obj = {
                "schema_version": 1,
                "sample_sha256": sha,
                "entries": copy.deepcopy(ev_before["entries"]),
            }
            chain_obj["entries"][0]["claim"] += "!"
            tampered = call("zeus_verify", {"action": "verify_chain", "chain": chain_obj})
            assert tampered["valid"] is False and len(tampered["errors"]) >= 1

            # Wrong sample SHA-256
            wrong_sha = call("zeus_verify", {
                "action": "verify_chain",
                "expected_sample_sha256": "f" * 64,
            })
            assert wrong_sha["valid"] is False

            # Stale mapping revision
            stale_rev = call("zeus_verify", {
                "action": "verify_chain",
                "expected_mapping_revision": 999,
            })
            assert stale_rev["valid"] is False

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Reopen .zeusdb and confirm full parity
        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ver_re = call("zeus_verify", {"action": "verify_chain", "strict_revision": True})
            assert ver_re["valid"] is True, ver_re
            assert ver_re["entry_count"] == 7
            assert ver_re["head_hash"] == ev_before["head_hash"]

            ssa_re = call("zeus_decompile_ssa", {"location": "decrypt_config"})
            assert "ZEUS_M16_VERIFIED_CFG" in ssa_re["lines"][0]["text"]
            ssa_pkt_re = call("zeus_decompile_ssa", {"location": "packet_sum"})
            assert ssa_pkt_re["lines"] == ssa_pkt_before["lines"]

    elapsed = time.perf_counter() - t0
    print(json.dumps({
        "suite": "m16_verify",
        "status": "PASS",
        "elapsed_s": round(elapsed, 3),
        "checks": [
            "autonomous_decrypt_buffer_zir_emu_and_ssa_update",
            "opaque_predicate_and_mba_equivalence_smt_z3",
            "fail_closed_refuted_negative_tests",
            "function_prototype_emu_verification_and_types",
            "sha256_evidence_chain_tamper_sample_revision_and_zeusdb_parity",
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
