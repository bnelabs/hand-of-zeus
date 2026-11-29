"""Verify Phase M16 Pillar 1: Multiplayer CRDT, Git .zeuslog 3-way merge, live zeus-sync server, and mixed-version compatibility."""

import argparse
import itertools
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


TARGET_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint32_t target_compute(uint32_t a, uint32_t b) {
    return (a ^ b) + 0x1337u;
}

int main(void) {
    return (int)(target_compute(10u, 20u) & 0x7fu);
}
"""


def find_free_port():
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def http_json(url, method="GET", body=None, headers=None):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if data is not None:
        req.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        req.add_header(k, v)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except urllib.error.HTTPError as err:
        return err.code, json.loads(err.read().decode("utf-8"))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("--zeus-sync", type=Path, default=None)
    args = parser.parse_args()

    zeus = args.zeus.resolve()
    zeus_sync = args.zeus_sync.resolve() if args.zeus_sync else zeus.with_name("zeus-sync")
    assert zeus.exists(), f"Missing {zeus}"
    assert zeus_sync.exists(), f"Missing {zeus_sync}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_m16_collab_") as tmp:
        tmp_dir = Path(tmp)
        src_c = tmp_dir / "target.c"
        bin_path = tmp_dir / "target"
        src_c.write_text(TARGET_C)
        subprocess.run(
            ["xcrun", "clang", "-O2", "-arch", "arm64", str(src_c), "-o", str(bin_path)],
            check=True,
        )

        # Find target_compute VA & sample sha256
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            ov = call("zeus_overview", {})
            fns = call("zeus_list", {"kind": "functions", "query": "target_compute"})
            assert fns["items"], "target_compute not found"
            fn_addr_hex = fns["items"][0]["start"]["address"]
            fn_addr = int(fn_addr_hex, 16)
            sha256 = call("zeus_workspace", {"action": "list"})["images"][0]["sha256"]

        # 1. Three concurrent peers: Alice, Bob, Carol
        def make_peer_ops(peer_id, mutations):
            with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
                ops = []
                for m in mutations:
                    res = call("zeus_collab", {"action": "record", "peer_id": peer_id, "mutation": m})
                    ops.append(res["op"])
                jsonl = call("zeus_collab", {"action": "export_jsonl", "peer_id": peer_id})["jsonl"]
                return ops, jsonl

        alice_ops, alice_jsonl = make_peer_ops("alice", [
            {"kind": "set_symbol_name", "address": fn_addr, "name": "alice_hash_fn"},
            {"kind": "set_bookmark", "address": fn_addr, "bookmarked": True},
        ])
        bob_ops, bob_jsonl = make_peer_ops("bob", [
            {"kind": "set_symbol_name", "address": fn_addr, "name": "bob_xor_mix"},
            {"kind": "define_type", "name": "MixState", "c_decl": "struct MixState { uint32_t acc; uint32_t salt; };"},
        ])
        carol_ops, carol_jsonl = make_peer_ops("carol", [
            {"kind": "set_comment", "address": fn_addr, "comment": "carol audited mix loop"},
            {"kind": "add_tag", "address": fn_addr, "tag": "crypto"},
            {"kind": "set_deobf_rule", "address": fn_addr, "rule": {"kind": "mba_formula", "summary": "(a^b)+0x1337", "formula": "(a ^ b) + 0x1337"}},
        ])

        peer_batches = [alice_ops, bob_ops, carol_ops]
        projected_states = []
        for perm in itertools.permutations([0, 1, 2]):
            with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
                for idx in perm:
                    call("zeus_collab", {"action": "apply_ops", "peer_id": "observer", "ops": peer_batches[idx]})
                # Idempotency check
                dup = call("zeus_collab", {"action": "apply_ops", "peer_id": "observer", "ops": peer_batches[perm[0]]})
                assert dup["accepted"] == 0 and dup["duplicates"] == len(peer_batches[perm[0]])
                st = call("zeus_collab", {"action": "project_state", "peer_id": "observer"})["state"]
                projected_states.append(st)

        for st in projected_states[1:]:
            assert st == projected_states[0], "CRDT failed commutativity/associativity check!"
        assert projected_states[0]["symbols"][str(fn_addr)] == "bob_xor_mix"
        assert projected_states[0]["comments"][str(fn_addr)] == "carol audited mix loop"
        assert projected_states[0]["bookmarks"][str(fn_addr)] is True
        assert "crypto" in projected_states[0]["tags"][str(fn_addr)]
        assert len(projected_states[0]["conflicts"]) == 1
        assert projected_states[0]["conflicts"][0]["target_key"] == f"sym:0x{fn_addr:X}"

        # 2. Git-friendly .zeuslog 3-way merge
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            m3 = call("zeus_collab", {
                "action": "git_merge3",
                "base_jsonl": "",
                "ours_jsonl": alice_jsonl,
                "theirs_jsonl": carol_jsonl,
                "apply": True,
            })["result"]
            assert m3["total_ops"] == 5, m3
            assert len(m3["merged_jsonl"].strip().splitlines()) == 5
            assert m3["state"]["symbols"][str(fn_addr)] == "alice_hash_fn"
            assert m3["state"]["comments"][str(fn_addr)] == "carol audited mix loop"

        # 3. Live zeus-sync TCP/HTTP server + auth + 409 guard + delta sync + .zeusdb parity
        port = find_free_port()
        persist_dir = tmp_dir / "sync_store"
        srv = subprocess.Popen(
            [str(zeus_sync), "--listen", f"127.0.0.1:{port}", "--token", "m16-secret", "--persist-dir", str(persist_dir)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            url = f"http://127.0.0.1:{port}"
            for _ in range(50):
                try:
                    code, health = http_json(f"{url}/health")
                    if code == 200:
                        break
                except Exception:
                    time.sleep(0.05)
            else:
                raise RuntimeError("zeus-sync failed to start")
            assert health["status"] == "ok"

            # Unauthenticated push -> 401
            code, _ = http_json(f"{url}/v1/push", method="POST", body={"sample_sha256": sha256, "ops": []})
            assert code == 401, f"Expected 401, got {code}"

            # Cross-sample pollution -> 409
            wrong_op = dict(alice_ops[0])
            wrong_op["sample_sha256"] = "0" * 64
            code, err_body = http_json(
                f"{url}/v1/push",
                method="POST",
                body={"sample_sha256": sha256, "ops": [wrong_op]},
                headers={"Authorization": "Bearer m16-secret"},
            )
            assert code == 409, f"Expected 409, got {code}: {err_body}"

            # Peer A pushes to server
            with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
                call("zeus_collab", {"action": "apply_ops", "peer_id": "alice", "ops": alice_ops})
                push_res = call("zeus_collab", {
                    "action": "sync_push",
                    "peer_id": "alice",
                    "server_url": url,
                    "auth_token": "m16-secret",
                })
                assert push_res["push"]["accepted"] == 2

            # Peer B pulls delta, adds Carol's ops, bidirectional syncs, and saves .zeusdb
            db_path = tmp_dir / "synced.zeusdb"
            with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
                pull_res = call("zeus_collab", {
                    "action": "sync_pull",
                    "peer_id": "bob",
                    "server_url": url,
                    "auth_token": "m16-secret",
                })
                assert pull_res["pull"]["accepted"] == 2
                call("zeus_collab", {"action": "apply_ops", "peer_id": "bob", "ops": carol_ops})
                bi_res = call("zeus_collab", {
                    "action": "sync_bidirectional",
                    "peer_id": "bob",
                    "server_url": url,
                    "auth_token": "m16-secret",
                })
                assert bi_res["push"]["accepted"] == 3
                dec_before = call("zeus_decompile_ssa", {"location": "alice_hash_fn"})
                call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

            # Reopen .zeusdb and verify full parity
            with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
                st = call("zeus_collab", {"action": "project_state", "peer_id": "reopened"})["state"]
                assert st["symbols"][str(fn_addr)] == "alice_hash_fn"
                assert st["comments"][str(fn_addr)] == "carol audited mix loop"
                dec_after = call("zeus_decompile_ssa", {"location": "alice_hash_fn"})
                assert dec_after["lines"][0]["text"] == dec_before["lines"][0]["text"]
                assert "[verified-m16]" in dec_after["lines"][0]["text"]

            assert (persist_dir / f"{sha256}.zeuslog").exists()
        finally:
            srv.terminate()
            srv.wait(timeout=5)

        # 4. Mixed-version .zeus.json v1 / v2 / unsupported v99 check
        for ver, should_ok in [(1, True), (2, True), (99, False)]:
            pfile = tmp_dir / f"v{ver}.zeus.json"
            pfile.write_text(json.dumps({
                "version": ver,
                "binary": str(bin_path),
                "sample": "executable",
                "sha256": sha256,
                "slice": 0,
                "raw": None,
                "firmware": None,
                "banks": [],
                "address": fn_addr,
                "annotations": {str(fn_addr): {"label": f"v{ver}_sym", "note": "mixed", "bookmarked": False}},
            }))
            res = subprocess.run(
                [str(zeus), "inspect", "--project", str(pfile)],
                capture_output=True,
                text=True,
            )
            if should_ok:
                assert res.returncode == 0, res.stderr
            else:
                assert res.returncode != 0
                assert "unsupported" in res.stderr.lower()

    elapsed = time.perf_counter() - t0
    print(json.dumps({
        "suite": "m16_collab",
        "status": "PASS",
        "elapsed_s": round(elapsed, 3),
        "checks": [
            "3_peer_crdt_commutativity_associativity_idempotency",
            "git_zeuslog_merge3",
            "live_zeus_sync_auth_409_delta_and_zeusdb_parity",
            "mixed_version_v1_v2_reopen_and_v99_reject",
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
