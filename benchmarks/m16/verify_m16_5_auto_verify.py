"""Verify Phase M16.5 Pillar 3.5: Self-directed auto_analyze, ECDSA P-256 evidence signing, permanent CFG pruning, and .zeusdb reopen parity."""

import argparse
import copy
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
    uint64_t magic;
    uint64_t len;
    uint64_t flags;
} AutoCtx;

__attribute__((noinline))
uint64_t sub_auto_opaque(uint64_t x, uint64_t y) {
    uint64_t vx = x;
    uint64_t vy = y;
    asm volatile("" : "+r"(vx), "+r"(vy));
    if (7ULL * vy * vy - 1ULL == vx * vx) {
        return 0xdeadbeefULL;
    }
    uint64_t xo = vx ^ vy;
    uint64_t an = vx & vy;
    asm volatile("" : "+r"(xo), "+r"(an));
    return xo + 2ULL * an + 9ULL;
}

__attribute__((noinline))
void sub_auto_decrypt(uint8_t *out) {
    static const uint8_t enc[16] = {
        'A'^0x5A, 'U'^0x5A, 'T'^0x5A, 'O'^0x5A,
        '_'^0x5A, 'M'^0x5A, '1'^0x5A, '6'^0x5A,
        '_'^0x5A, '5'^0x5A, '_'^0x5A, 'O'^0x5A,
        'K'^0x5A, 0x5A, 0, 0
    };
    for (size_t i = 0; i < 13; i++) {
        out[i] = (uint8_t)(enc[i] ^ 0x5Au);
    }
    out[13] = 0;
}

__attribute__((noinline))
uint64_t sub_auto_struct(const AutoCtx *ctx) {
    return ctx->magic + ctx->len + ctx->flags;
}

int main(void) {
    uint8_t buf[16];
    sub_auto_decrypt(buf);
    AutoCtx ctx = {0x1111, 0x2222, 0x3333};
    return (int)((sub_auto_opaque(3, 5) + sub_auto_struct(&ctx) + buf[0]) & 0x7fULL);
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_m16_5_verify_") as tmp:
        tmp_dir = Path(tmp)
        src_c = tmp_dir / "target.c"
        bin_path = tmp_dir / "target"
        src_c.write_text(TARGET_C)
        subprocess.run(
            ["xcrun", "clang", "-O1", "-arch", "arm64", str(src_c), "-o", str(bin_path)],
            check=True,
        )

        db_path = tmp_dir / "auto_verified.zeusdb"
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            sha = call("zeus_workspace", {"action": "list"})["images"][0]["sha256"]
            before_decomp = "\n".join(
                l["text"]
                for l in call("zeus_decompile_ssa", {"location": "_sub_auto_opaque"})["lines"]
            )
            assert "deadbeef" in before_decomp.lower(), before_decomp

            # 1. Generate P-256 keypair
            kp = call("zeus_verify", {"action": "generate_keypair", "signer_id": "hoz-ci"})
            secret_hex = kp["secret_hex"]
            pubkey_hex = kp["pubkey_hex"]
            assert len(secret_hex) == 64 and len(pubkey_hex) == 66, kp

            # 2. Run self-directed auto_analyze with P-256 signing
            auto_res = call(
                "zeus_verify",
                {
                    "action": "auto_analyze",
                    "peer_id": "auto_bot",
                    "signer_id": "hoz-ci",
                    "signer_secret_hex": secret_hex,
                    "max_functions": 32,
                },
            )
            assert auto_res["functions_scanned"] >= 3, auto_res
            assert auto_res["findings_count"] >= 3, auto_res
            assert auto_res["committed_count"] >= 3, auto_res
            assert len(auto_res["deobf_findings"]) >= 1, auto_res
            assert auto_res["deobf_findings"][0]["opaque_branches_pruned"] >= 1, auto_res
            assert (
                len(auto_res["decryptor_findings"]) >= 1
                and auto_res["decryptor_findings"][0]["plaintext"] == "AUTO_M16_5_OK"
            ), auto_res
            assert len(auto_res["prototype_findings"]) >= 1, auto_res

            # 3. Verify chain with strict P-256 pubkey policy
            vc_ok = call(
                "zeus_verify",
                {
                    "action": "verify_chain",
                    "expected_sample_sha256": sha,
                    "required_pubkey_hex": pubkey_hex,
                    "require_signatures": True,
                    "strict_revision": True,
                },
            )
            assert vc_ok["valid"] is True, vc_ok
            assert vc_ok["verified_signatures"] == vc_ok["entry_count"] and vc_ok["entry_count"] >= 2, vc_ok

            # Wrong pubkey fails closed
            wrong_kp = call("zeus_verify", {"action": "generate_keypair", "signer_id": "mallory"})
            vc_wrong_pk = call(
                "zeus_verify",
                {
                    "action": "verify_chain",
                    "required_pubkey_hex": wrong_kp["pubkey_hex"],
                    "require_signatures": True,
                },
            )
            assert vc_wrong_pk["valid"] is False, vc_wrong_pk

            # Tampered signature fails closed
            ev_list = call("zeus_verify", {"action": "list_evidence"})
            tampered = {
                "schema_version": 1,
                "sample_sha256": sha,
                "entries": copy.deepcopy(ev_list["entries"]),
            }
            orig_sig = tampered["entries"][0]["signature_hex"]
            tampered["entries"][0]["signature_hex"] = ("00" if not orig_sig.startswith("00") else "ff") + orig_sig[2:]
            vc_forged = call(
                "zeus_verify",
                {
                    "action": "verify_chain",
                    "chain": tampered,
                    "required_pubkey_hex": pubkey_hex,
                    "require_signatures": True,
                },
            )
            assert vc_forged["valid"] is False, vc_forged

            # 4. Permanent CFG pruning in zeus_decompile_ssa WITHOUT deobfuscate=True
            decomp = call("zeus_decompile_ssa", {"location": "_sub_auto_opaque"})
            text = "\n".join(l["text"] for l in decomp["lines"])
            assert "deadbeef" not in text.lower(), text
            assert decomp.get("verified_m16_rules"), decomp

            # 5. Signed SARIF & Markdown exports
            sarif = call("zeus_verify", {"action": "export_report", "format": "sarif"})["report"]
            verify_results = [
                r for r in sarif["runs"][0]["results"] if r["ruleId"].startswith("zeus/verify/")
            ]
            assert verify_results and verify_results[0]["properties"]["signature_hex"], verify_results
            md = call("zeus_verify", {"action": "export_report", "format": "markdown"})["markdown"]
            assert "SIGNED P-256:" in md, md

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # 6. Reopen .zeusdb -> permanent CFG pruning + P-256 verification persist 100%
        with mcp([str(zeus), "--mcp", str(db_path)]) as (call2, _):
            vc2 = call2(
                "zeus_verify",
                {
                    "action": "verify_chain",
                    "expected_sample_sha256": sha,
                    "required_pubkey_hex": pubkey_hex,
                    "require_signatures": True,
                    "strict_revision": True,
                },
            )
            assert vc2["valid"] is True and vc2["verified_signatures"] == vc2["entry_count"], vc2

            decomp2 = call2("zeus_decompile_ssa", {"location": "_sub_auto_opaque"})
            text2 = "\n".join(l["text"] for l in decomp2["lines"])
            assert "deadbeef" not in text2.lower(), text2

    dt = time.perf_counter() - t0
    print(f"PASS M16.5 Pillar 3.5 (Self-Directed auto_analyze, ECDSA P-256 Attestation, Permanent CFG Pruning) in {dt:.2f}s")


if __name__ == "__main__":
    main()
