#!/usr/bin/env python3
"""Verify O1.6 on independent, relocated synthetic fixtures."""

import argparse
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

from fixtures import BASE, O15, ROOT, assemble_cores, avb_image, cockpit, large_payload, payload, super_image

O1 = O15["O1"]


def sha(data):
    return hashlib.sha256(data).hexdigest()


def json_file(path, value):
    path.write_text(json.dumps(value))
    return path


def rejected(binary, label, args, reason, no_output=None):
    result = subprocess.run(["/usr/bin/time", "-l", str(binary), "ecu", *map(str, args)],
                            capture_output=True, text=True, timeout=60)
    assert result.returncode and reason in result.stderr, (label, result.stderr)
    assert no_output is None or not no_output.exists(), no_output
    rss = re.search(r"(\d+)\s+maximum resident set size", result.stderr)
    elapsed = re.search(r"([\d.]+)\s+real", result.stderr)
    assert rss and elapsed and 0 < (peak := int(rss[1]) / 1024**2) < 200, result.stderr
    print(f"{label}: wall={elapsed[1]}s peak_rss={peak:.2f} MiB")


def cli(binary, label, *arguments):
    return O1["cli"](binary, label, *map(str, arguments))


def query(binary, label, db, calls):
    launch = ["--project", str(db)] if db else []
    return [O1["unwrap"](response) for response in O1["mcp"](binary, label, launch, calls)]


def check_ipc(binary, legacy, directory, headless, java_home, seed):
    host_base, peer_base, host, peer, ref = assemble_cores(directory, headless, java_home, seed)
    cold_manifest = O15["create_manifest"](directory, host, peer)
    cold_manifest["cores"][0]["architecture"] = "Arm64"
    cold_manifest["cores"][0]["entries"]["read_queue"] = BASE + 0x40
    host_name, peer_name = f"gateway_{seed}", f"peer_{seed}"
    cold_manifest["cores"][0]["name"] = host_name
    cold_manifest["cores"][1]["name"] = peer_name
    regions = cold_manifest["shared_regions"]
    for index, region in enumerate(regions):
        region["name"] = f"channel-{seed}-{index}"
        region["views"] = {host_name: host_base + index * 4, peer_name: peer_base + index * 4}
    ring = f"ring-{seed}"
    regions.append({"name": ring, "kind": "shared_ram", "size": 16,
                    "views": {host_name: host_base + 0x80, peer_name: peer_base + 0x80}})
    if legacy:
        legacy_db = O15["assemble"](legacy, directory, "old", cold_manifest)
        assert O15["graph"](legacy, legacy_db)[0] == [], "O1.5 unexpectedly reports an AArch64 edge"
        assert len(O15["graph"](binary, legacy_db)[0]) == 2
        print("Reopen of O1.5 database recovered both AArch64 links")
    manifest = dict(cold_manifest)
    value = (0x12300000 + seed).to_bytes(4, "little")
    expected_value, expected_memory, _ = ref[1]["host", 0]
    assert expected_value == int.from_bytes(value, "little") and expected_memory == value + value
    sample = [
        ("write", peer_name, BASE + 4, peer_base + 4, value),
        ("read", host_name, BASE + 0x20, host_base + 4, value),
        ("write", host_name, BASE + 0x24, host_base, value),
        ("read", peer_name, BASE + 2, peer_base, value),
        # A byte overwritten after the first full-word store prevents re-pairing.
        ("write", host_name, BASE + 0x24, host_base + 1, b"\xaa"),
        ("read", peer_name, BASE + 2, peer_base, value),
    ]
    trace = {
        "clock": "bench.common",
        "images": {host_name: sha(host.read_bytes()), peer_name: sha(peer.read_bytes())},
        "complete_regions": [region["name"] for region in regions],
        "events": [{"timestamp": 20 + i * 5, "core": core, "instruction": instruction, "address": address,
                    "kind": kind, "bytes": list(raw)}
                   for i, (kind, core, instruction, address, raw) in enumerate(sample)],
    }
    trace_path = json_file(directory / "capture.json", trace)
    manifest["ipc_trace"] = trace_path.name
    db = O15["assemble"](binary, directory, "o16", manifest)
    edges, accesses, observed, sources, extents, function, executed = query(
        binary, f"AArch64 graph, trace and replay seed {seed}", db,
        [O1["ecu"]("soc_ipc_graph", view="edges"),
         O1["ecu"]("soc_ipc_graph", view="accesses", core=host_name),
         O1["ecu"]("soc_ipc_graph", view="observations"),
         O1["ecu"]("soc_ipc_graph", view="sources", core=host_name, limit=1),
         O1["ecu"]("soc_ipc_graph", view="extents", core=host_name, partition="code"),
         ("zeus_function", {"location": f"{host_name}!{BASE:#x}", "view": "assembly"}),
         ("zeus_emulate", {"location": f"{host_name}!{BASE:#x}",
                           "memory": [{"address": hex(host_base), "hex": (bytes(4) + value).hex()}],
                           "write_page": {"limit": 64}})])
    assert edges["total"] == 2 and edges["call_contexts_scanned"] >= 1, edges
    assert sorted((edge["writer"]["instruction"], edge["reader"]["instruction"]) for edge in edges["items"]) == [
        (BASE + 4, BASE + 0x20), (BASE + 0x24, BASE + 2)]
    assert {r["caller_instruction"] for r in accesses["items"] if r["region"] != ring} == {BASE + 12}
    bounded, = [r for r in accesses["items"] if r["region"] == ring]
    assert (bounded["endpoint"]["instruction"], bounded["endpoint"]["address"], bounded["last_possible_address"]) == (
        BASE + 0x54, host_base + 0x80, host_base + 0x8C), bounded
    assert observed["total"] == 2 and observed["trace"]["sha256"] == sha(trace_path.read_bytes())
    assert sorted((r["write_event"], r["read_event"], r["bytes"]) for r in observed["items"]) == [
        (0, 1, list(value)), (2, 3, list(value))]
    assert sources["items"][0]["sha256"] == sha(host.read_bytes())
    assert [r["file_offset"] for r in extents["items"]] == [0]
    decoded = {int(row["location"]["address"], 16): row["bytes_hex"] for row in function["items"]}
    for pc, (raw, _) in ref[0]["host"].items():
        if pc < BASE + 0x20:
            assert bytes.fromhex(decoded[pc]) == bytes.fromhex(raw), (pc, decoded)
    assert executed["unlifted_steps"] == 0 and executed["return_value_dec"] == expected_value, executed
    writes = {int(row["address"], 16): row["hex"] for row in executed["written_ranges"]["items"]}
    assert bytes.fromhex(writes[host_base]) == expected_memory[:4]

    badtrace = dict(trace)
    badtrace["images"] = {**trace["images"], host_name: "0" * 64}
    manifest["ipc_trace"] = json_file(directory / "bad_trace.json", badtrace).name
    bad = json_file(directory / "bad_manifest.json", manifest)
    output = directory / "bad.zeusdb"
    rejected(binary, "Invalid trace build hash", ["assemble-flash", "--manifest", bad, "--project", output],
             "IPC capture image hash mismatch", output)


def check_packed_flash(binary, directory):
    size = 18 * 1024**2
    core = {"name": "gateway", "architecture": "Arm64", "partitions": []}
    expected = []
    for index in range(2):
        image = directory / f"flash-data-{index}.img"
        start, tail = bytes([0x52 + index] * 8), bytes([0x62 + index] * 8)
        with image.open("wb") as file:
            file.write(start)
            file.seek(size - len(tail))
            file.write(tail)
        base = 0x20000000 + index * (size + 4096)
        name = f"data{index}"
        core["partitions"].append({"name": name, "path": image.name, "base": base, "executable": False})
        with image.open("rb") as file:
            fingerprint = hashlib.file_digest(file, "sha256").hexdigest()
        expected.append((image, name, base, start, tail, fingerprint))
    manifest = json_file(directory / "packed.json", {"cores": [core]})
    project = directory / "packed.zeusdb"
    result = cli(binary, "Assemble 36 MiB packed flash", "assemble-flash",
                 "--manifest", manifest, "--project", project)
    assert result["project"] == str(project)
    calls = [O1["ecu"]("soc_ipc_graph", view="sources", core=core["name"])]
    for image, name, base, start, tail, fingerprint in expected:
        image.unlink()
        calls.extend([O1["ecu"]("soc_ipc_graph", view="extents", core=core["name"], partition=name),
                      O1["ecu"]("ovc_overlay", core=core["name"], address=base, length=len(start)),
                      O1["ecu"]("ovc_overlay", core=core["name"], address=base + size - len(tail), length=len(tail))])
    sources, *pages = query(binary, "Reopen 36 MiB flash without inputs", project, calls)
    assert sources["total"] == len(expected)
    for index, (_, name, base, start, tail, fingerprint) in enumerate(expected):
        source = sources["items"][index]
        extent, first, last = pages[index * 3:index * 3 + 3]
        assert (source["partition"], source["size"], source["sha256"]) == (name, size, fingerprint)
        assert extent["items"] == [{"address": base, "size": size, "file_offset": 0, "packed_offset": index * size}]
        assert bytes.fromhex(first["memory"]["hex"]) == start
        assert bytes.fromhex(last["memory"]["hex"]) == tail


def check_ota(binary, directory, seed, large):
    for delta in (False, True):
        incoming, source, partition, expected = payload(directory, delta=delta, seed=seed)
        label = "delta" if delta else "full"
        out = directory / f"{label}_partition.img"
        report = cli(binary, f"Inspect {label} OTA", "android-ota", "--image", incoming)
        assert report["partitions"]["items"][0]["target_sha256"] == sha(expected)
        first_range = cli(binary, "OTA provenance range", "android-ota", "--image", incoming,
                          "--view", "extents", "--partition", partition, "--limit", 1)
        assert first_range["next_offset"] == 1 and first_range["items"][0]["space"] == "payload"
        assert first_range["items"][0]["offset"] == report["data_offset"]
        args = ["android-ota", "--image", incoming, "--partition", partition]
        extra = ["--base", source] if delta else []
        info = cli(binary, f"Reconstruct {label} OTA", *args, *extra, "--output", out)
        assert out.read_bytes() == expected and info["output_sha256"] == sha(expected)
        assert info["source_sha256"] == (sha(source.read_bytes()) if delta else None)
        if delta:
            wrong = directory / "wrong.img"
            wrong.write_bytes(bytes(source.stat().st_size))
            no_out = directory / "no_delta.img"
            rejected(binary, "Wrong delta base", [*args, "--base", wrong, "--output", no_out],
                     "base partition size or SHA-256 mismatch", no_out)
        else:
            bad = bytearray(incoming.read_bytes())
            bad[-1] ^= 0x80
            incoming.write_bytes(bad)
            no_out = directory / "no_full.img"
            rejected(binary, "Corrupt OTA replacement", [*args, "--output", no_out], "blob SHA-256 mismatch", no_out)
    if large:
        incoming, size, expected = large_payload(directory)
        out = directory / "large_product.img"
        info = cli(binary, "Reconstruct 2 GiB RAW OTA partition", "android-ota", "--image", incoming,
                   "--partition", "product", "--output", out)
        assert out.stat().st_size == info["output_size"] == size and info["output_sha256"] == expected
        with out.open("rb") as file:
            assert hashlib.file_digest(file, "sha256").hexdigest() == expected
        out.unlink()


def check_super_and_avb(binary, directory, seed):
    for sparse, backup in [(False, False), (True, True)]:
        incoming, (name, expected) = super_image(directory, seed=seed, sparse=sparse, backup=backup)
        args = ["android-super", "--image", incoming]
        if not sparse:
            rejected(binary, "Explicit slot required", args, "Select the liblp metadata slot explicitly")
        report = cli(binary, "Super slot B metadata", *args, "--slot", 1)
        assert report["sparse"] == sparse and report["metadata_copy"] == ("backup" if backup else "primary")
        assert report["page"]["items"][0]["name"] == name
        out = directory / f"vendor-{sparse}.img"
        result = cli(binary, "Super slot B extraction", *args, "--slot", 1, "--partition", name, "--output", out)
        assert out.read_bytes() == expected and result["output_sha256"] == sha(expected)
        if sparse:
            raw = incoming.read_bytes()
            incoming.write_bytes(raw[:-1] + bytes([raw[-1] ^ 1]))
            rejected(binary, "Corrupt sparse CRC", [*args, "--slot", 1], "Android sparse image CRC-32 mismatch")
    incoming, (name, _) = super_image(directory, seed=seed, sparse=True, missing_data=True)
    no_output = directory / "hole.img"
    rejected(binary, "Uncaptured sparse extent", ["android-super", "--image", incoming, "--slot", 1,
             "--partition", name, "--output", no_output], "unspecified Android sparse blocks", no_output)

    for footer in (False, True):
        image, part, expected = avb_image(directory, seed=seed, footer=footer)
        args = ("android-avb", "--image", image)
        rows, = query(binary, "Inspect AVB via MCP", None,
                      [O1["ecu"]("android_avb", image_path=str(image), limit=1)])
        assert rows["metadata_digest_valid"] is True and rows["signature_verified"] is False
        desc = rows["descriptors"]["items"][0]
        assert (desc["kind"], desc["partition"], desc["digest"]) == ("hash", part, expected)
        assert rows["vbmeta_offset"] == (4096 if footer else 0), args
    image, _, _ = avb_image(directory, seed=seed, corrupt=True)
    rejected(binary, "Corrupt vbmeta", ["android-avb", "--image", image], "AVB metadata SHA-256 mismatch")


def check_ivi(binary, directory, seed):
    spec, interface, instance, provider = cockpit(directory, seed)
    manifest = json_file(directory / "ivi.json", spec)
    services, observations, clients = query(binary, "AAOS declarations, DEX calls and Perfetto links", None, [
        O1["ecu"]("ivi_services", manifest_path=str(manifest)),
        O1["ecu"]("ivi_services", manifest_path=str(manifest), view="observations"),
        O1["ecu"]("ivi_services", manifest_path=str(manifest), view="clients"),
    ])
    assert services["total"] == 2 and services["items"][1]["providers"] == []
    service = services["items"][0]
    assert (service["interface"], service["instance"], service["versions"]) == (interface, instance, ["2"])
    assert service["providers"][0]["artifact"]["sha256"] == sha(provider.read_bytes())
    assert service["providers"][0]["artifact"]["elf_machine"] == 183
    first, second = observations["items"]
    assert (first["client"], first["instance"], first["method"]) == (f"client,{seed}", instance, "getValues")
    assert second["instance"] is None and second["provider"] is None
    assert clients["total"] == 1
    item = clients["items"][0]
    assert (item["domain"], item["instance"], item["caller_method"], item["target_method"], item["dex_pc"]) == (
        "cockpit", instance, "request", "getValues", 0)
    assert item["sha256"] == sha((directory / "client.dex").read_bytes())


def check_aosp_avb(binary, directory, avbtool):
    tool = [sys.executable, "-B", str(avbtool)]
    partition_bytes = b"\xa1" * 4096
    for bits in (2048, 4096, 8192):
        key = directory / f"lab-key-{bits}.pem"
        subprocess.run(["openssl", "genrsa", "-out", str(key), str(bits)],
                       check=True, capture_output=True, timeout=90)
        pubkey = key.with_suffix(".avbpubkey")
        subprocess.run(tool + ["extract_public_key", "--key", str(key), "--output", str(pubkey)],
                       check=True, capture_output=True, timeout=30)
        fingerprint = sha(pubkey.read_bytes())
        for hash_name in ("sha256", "sha512"):
            algorithm = f"{hash_name.upper()}_RSA{bits}"
            partition = f"vendor_o16_{bits}_{hash_name}"
            image = directory / f"{partition}.img"
            image.write_bytes(partition_bytes)
            subprocess.run(tool + ["add_hash_footer", "--image", str(image), "--partition_size", "131072",
                                   "--partition_name", partition, "--hash_algorithm", hash_name, "--salt", "54d2",
                                   "--algorithm", algorithm, "--key", str(key)],
                           check=True, capture_output=True, timeout=30)
            verified = subprocess.run(tool + ["verify_image", "--image", str(image), "--key", str(key)],
                                      check=True, capture_output=True, timeout=30, text=True)
            assert "Successfully verified" in verified.stdout, verified.stdout
            args = ["android-avb", "--image", image, "--partition", partition, "--trusted-key-sha256", fingerprint]
            result = cli(binary, f"Verify AOSP-generated {algorithm} AVB", *args)
            assert result["metadata_digest_valid"] and result["signature_present"] and result["signature_verified"]
            item = result["descriptors"]["items"][0]
            expected = hashlib.new(hash_name, bytes.fromhex("54d2") + partition_bytes)
            assert item["partition"] == partition and item["digest"] == expected.hexdigest()
            assert result["partition_hash"]["digest"] == item["digest"]
            rejected(binary, "Wrong AVB trust pin", [*args[:-1], "0" * 64], "differs from the trusted key")
            raw = bytearray(image.read_bytes())
            raw[100] ^= 1
            image.write_bytes(raw)
            rejected(binary, "Changed AVB partition bytes", args, "AVB partition digest mismatch")
            raw[100] ^= 1
            raw[result["vbmeta_offset"] + 256 + expected.digest_size] ^= 1
            image.write_bytes(raw)
            rejected(binary, "Changed RSA signature bytes", args, "AVB metadata RSA signature mismatch")


def check_nxp_queue(binary, directory, source):
    directory.mkdir()
    shim = directory / "ipc-os.h"
    shim.write_text("#include <stdint.h>\n#include <stddef.h>\n#include <errno.h>\n#include <string.h>\n")
    exe = directory / "nxp-queue"
    harness = Path(__file__).with_name("nxp_queue_fixture.c")
    compile_result = subprocess.run(["cc", "-std=c11", "-Wall", "-Wextra", "-Werror", "-O2",
                                     "-I", str(directory), "-I", str(source), str(source / "ipc-queue.c"),
                                     str(harness), "-o", str(exe)], capture_output=True, text=True, timeout=30)
    assert compile_result.returncode == 0, compile_result.stderr
    for slots, size in [(3, 8), (5, 16)]:
        subprocess.run([str(exe), str(slots), str(size)], cwd=directory, check=True, timeout=30)
        local, remote = directory / "local.img", directory / "remote.img"
        spec = json_file(directory / "ipcf.json", {
            "local": {"name": "linux", "path": local.name, "offset": 16},
            "remote": {"name": "rtos", "path": remote.name, "offset": 24},
            "usable_slots": slots, "element_size": size, "endian": "Little",
        })
        pages = query(binary, f"NXP reference queue with {slots} usable slots", None, [
            O1["ecu"]("ipcf_snapshot", manifest_path=str(spec), limit=1),
            O1["ecu"]("ipcf_snapshot", manifest_path=str(spec), limit=64, offset=1),
        ])
        assert pages[0]["next_offset"] == 1 and pages[1]["next_offset"] is None
        assert pages[0]["local"]["sha256"] == sha(local.read_bytes())
        rows = pages[0]["items"] + pages[1]["items"]
        expect = [0x40 + slots - 1, *range(0x60, 0x60 + slots - 1), 0x83]
        assert [r["hex"] for r in rows] == [bytes([value] * size).hex() for value in expect]
        assert [r["ring_index"] for r in rows] == [slots - 1, slots, *range(slots - 2), 1]
        assert rows[-1]["source"] == "rtos" and rows[-1]["destination"] == "linux"
        original = local.read_bytes()
        image = bytearray(original)
        write_offset = 16 + 8
        image[write_offset:write_offset + 4] = bytes([255] * 4)
        local.write_bytes(image)
        rejected(binary, "Invalid IPCF ring index", ["ipcf-snapshot", "--manifest", spec],
                 "ring index exceeds its slots")
        image = bytearray(original)
        image[16] ^= 1
        local.write_bytes(image)
        rejected(binary, "Uninitialized IPCF ring", ["ipcf-snapshot", "--manifest", spec],
                 "ring is not initialized")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zeus", type=Path, default=ROOT / "target/release/zeus-headless")
    parser.add_argument("--ghidra-headless", type=Path, required=True)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--legacy-zeus", type=Path, help="O1.5 executable for identical-input comparison")
    parser.add_argument("--avbtool", type=Path, help="Optional AOSP test oracle")
    parser.add_argument("--nxp-source-dir", type=Path, help="Optional upstream NXP IPCF source checkout")
    parser.add_argument("--large", action="store_true")
    args = parser.parse_args()
    binary = args.zeus.resolve()
    legacy = args.legacy_zeus.resolve() if args.legacy_zeus else None
    with tempfile.TemporaryDirectory(prefix="hoz-o16-") as temp:
        directory = Path(temp).resolve()
        for seed in (2, 19):
            case = directory / str(seed)
            case.mkdir()
            check_ipc(binary, legacy if seed == 2 else None, case, args.ghidra_headless.resolve(), args.java_home, seed)
            check_ota(binary, case, seed, args.large and seed == 2)
            check_super_and_avb(binary, case, seed)
            check_ivi(binary, case, seed)
        if args.large:
            check_packed_flash(binary, directory)
        if args.avbtool:
            check_aosp_avb(binary, directory, args.avbtool.resolve())
        if args.nxp_source_dir:
            check_nxp_queue(binary, directory / "ipcf", args.nxp_source_dir.resolve())
    print("O1.6 synthetic verification PASS")


if __name__ == "__main__":
    main()
