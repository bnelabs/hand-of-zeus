"""Verify Phase M16.5 Pillar 1.5: RBAC, SSE live push, Peer Presence, LocalVar CRDT, Interactive Conflict Resolution & Event Sourcing."""

import argparse
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402


TARGET_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t target_compute(uint64_t a, uint64_t b) {
    uint64_t local_acc = (a ^ b) + 0x1337ULL;
    return local_acc * 3ULL;
}

int main(void) {
    return (int)(target_compute(10ULL, 20ULL) & 0x7fULL);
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
    with tempfile.TemporaryDirectory(prefix="hoz_m16_5_collab_") as tmp:
        tmp_dir = Path(tmp)
        src_c = tmp_dir / "target.c"
        bin_path = tmp_dir / "target"
        src_c.write_text(TARGET_C)
        subprocess.run(
            ["xcrun", "clang", "-O1", "-arch", "arm64", str(src_c), "-o", str(bin_path)],
            check=True,
        )

        sync_dir = tmp_dir / "sync_store"
        port = find_free_port()
        sync_proc = subprocess.Popen(
            [
                str(zeus_sync),
                "--listen",
                f"127.0.0.1:{port}",
                "--token",
                "admintok",
                "--tokens",
                "vtok=viewer,atok=analyst",
                "--persist-dir",
                str(sync_dir),
            ],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        server_url = f"http://127.0.0.1:{port}"
        try:
            for _ in range(40):
                try:
                    code, h = http_json(f"{server_url}/health")
                    if code == 200 and h.get("status") == "ok":
                        break
                except Exception:
                    time.sleep(0.05)
            else:
                raise RuntimeError("zeus-sync failed health check")

            db_path = tmp_dir / "collab_m16_5.zeusdb"
            with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
                call("zeus_overview", {})
                fns = call("zeus_list", {"kind": "functions", "query": "target_compute"})
                assert fns["items"], "target_compute missing"
                fn_addr = int(fns["items"][0]["start"]["address"], 16)

                # Target local variable slot v0 in target_compute SSA decompilation
                slot_name = "v0"

                # 1. Event-sourced zeus_note -> CRDT log
                call(
                    "zeus_note",
                    {
                        "revision": 1,
                        "location": f"0x{fn_addr:X}",
                        "label": "alice_target_fn",
                        "note": "event-sourced note",
                    },
                )
                status = call("zeus_collab", {"action": "status", "peer_id": "alice"})
                assert status["total_ops"] >= 2, f"Expected event-sourced CRDT ops: {status}"

                # 2. RBAC: Viewer token denied on push (403)
                try:
                    call(
                        "zeus_collab",
                        {
                            "action": "sync_push",
                            "peer_id": "alice",
                            "server_url": server_url,
                            "auth_token": "vtok",
                        },
                    )
                    raise AssertionError("Viewer token should be rejected with 403")
                except McpToolError as err:
                    assert "403" in str(err), err

                # Analyst pushes cleanly
                pushed = call(
                    "zeus_collab",
                    {
                        "action": "sync_push",
                        "peer_id": "alice",
                        "server_url": server_url,
                        "auth_token": "atok",
                    },
                )
                assert pushed["push"]["accepted"] >= 2, pushed

                # 3. Presence update + viewer presence_list
                call(
                    "zeus_collab",
                    {
                        "action": "presence_update",
                        "peer_id": "alice",
                        "server_url": server_url,
                        "auth_token": "atok",
                        "address": f"0x{fn_addr:X}",
                        "function_name": "alice_target_fn",
                        "status": "decompiling",
                    },
                )
                plist = call(
                    "zeus_collab",
                    {
                        "action": "presence_list",
                        "peer_id": "viewer_bob",
                        "server_url": server_url,
                        "auth_token": "vtok",
                    },
                )
                assert plist["count"] == 1 and plist["peers"][0]["peer_id"] == "alice", plist

                # 4. Concurrent local-var edit + live SSE subscriber + interactive conflict resolution
                sse_result = {}

                def run_bob_sse():
                    with mcp([str(zeus), "--mcp", str(bin_path)]) as (bob_call, _):
                        bob_call("zeus_overview", {})
                        bob_call(
                            "zeus_collab",
                            {
                                "action": "record",
                                "peer_id": "bob",
                                "mutation": {
                                    "kind": "rename_local_var",
                                    "function_addr": fn_addr,
                                    "slot": slot_name,
                                    "name": "bob_acc_chosen",
                                },
                            },
                        )
                        sse_res = bob_call(
                            "zeus_collab",
                            {
                                "action": "subscribe_sse",
                                "peer_id": "bob",
                                "server_url": server_url,
                                "auth_token": "vtok",
                                "since_seq": 0,
                                "timeout_ms": 2500,
                                "max_events": 1,
                                "apply": True,
                            },
                        )
                        sse_result["res"] = sse_res

                t_sse = threading.Thread(target=run_bob_sse, daemon=True)
                t_sse.start()
                time.sleep(0.15)

                # Alice records concurrent edit on the same local slot & pushes (waking SSE)
                rec_a = call(
                    "zeus_collab",
                    {
                        "action": "record",
                        "peer_id": "alice",
                        "mutation": {
                            "kind": "rename_local_var",
                            "function_addr": fn_addr,
                            "slot": slot_name,
                            "name": "alice_acc_tmp",
                        },
                    },
                )
                call(
                    "zeus_collab",
                    {
                        "action": "sync_push",
                        "peer_id": "alice",
                        "server_url": server_url,
                        "auth_token": "atok",
                    },
                )
                t_sse.join(timeout=6)
                assert sse_result.get("res"), "SSE thread did not finish"
                evs = sse_result["res"]["events"]
                assert any(e["event"] == "ready" for e in evs), evs
                assert any(e["event"] == "op" for e in evs), evs

                # Create Bob op locally in Alice's session concurrently (without Alice's parent) to trigger conflict & resolve it
                with mcp([str(zeus), "--mcp", str(bin_path)]) as (bob2_call, _):
                    bob2_call("zeus_overview", {})
                    rec_b = bob2_call(
                        "zeus_collab",
                        {
                            "action": "record",
                            "peer_id": "bob",
                            "mutation": {
                                "kind": "rename_local_var",
                                "function_addr": fn_addr,
                                "slot": slot_name,
                                "name": "bob_resolved_acc",
                            },
                        },
                    )
                    bob_op = rec_b["op"]

                applied = call(
                    "zeus_collab",
                    {"action": "apply_ops", "peer_id": "alice", "ops": [bob_op]},
                )
                assert applied["conflicts_count"] >= 1, applied
                c = applied["conflicts"][0]
                resolved = call(
                    "zeus_collab",
                    {
                        "action": "resolve_conflict",
                        "peer_id": "alice",
                        "target_key": c["target_key"],
                        "chosen_op_hash": bob_op["op_hash"],
                    },
                )
                assert resolved["conflicts_count"] == 0, resolved
                assert len(resolved["resolved_conflicts"]) == 1, resolved

                # Verify RBAC audit log: analyst gets 403, admin succeeds + audit jsonl exists
                try:
                    call(
                        "zeus_collab",
                        {
                            "action": "audit_log",
                            "server_url": server_url,
                            "auth_token": "atok",
                        },
                    )
                    raise AssertionError("Analyst token must be denied /v1/audit")
                except McpToolError as err:
                    assert "403" in str(err), err

                audit = call(
                    "zeus_collab",
                    {
                        "action": "audit_log",
                        "server_url": server_url,
                        "auth_token": "admintok",
                        "limit": 50,
                    },
                )
                assert any(e["outcome"] == "denied_403" for e in audit["events"]), audit
                assert (sync_dir / "sync_audit.jsonl").exists()

                call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

            # Reopen .zeusdb and verify CRDT resolved local var + event-sourced ops survived
            with mcp([str(zeus), "--mcp", str(db_path)]) as (call2, _):
                st2 = call2("zeus_collab", {"action": "status", "peer_id": "alice"})
                assert st2["conflicts_count"] == 0 and st2["total_ops"] >= 4, st2
                proj2 = call2("zeus_collab", {"action": "project_state", "peer_id": "alice"})
                assert any(
                    v.get("name") == "bob_resolved_acc"
                    for _, v in proj2["state"]["local_vars"]
                ), proj2
                decomp2 = call2("zeus_decompile_ssa", {"location": f"0x{fn_addr:X}"})
                text2 = "\n".join(line["text"] for line in decomp2["lines"])
                assert "bob_resolved_acc" in text2, text2
        finally:
            sync_proc.terminate()
            sync_proc.wait(timeout=3)

    dt = time.perf_counter() - t0
    print(f"PASS M16.5 Pillar 1.5 (RBAC, SSE, Presence, Conflict Resolution, LocalVars, Event Sourcing) in {dt:.2f}s")


if __name__ == "__main__":
    main()
