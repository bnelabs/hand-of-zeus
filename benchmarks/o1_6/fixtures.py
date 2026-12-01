"""Independent inputs. Instruction bytes come from Ghidra, images from Python."""

import bz2
import hashlib
import lzma
import os
from pathlib import Path
import runpy
import struct
import subprocess
import zlib

ROOT = Path(__file__).resolve().parents[2]
O15 = runpy.run_path(str(ROOT / "benchmarks/o1_5/verify_o1_5_ecu_soc.py"))
BASE = O15["BASE"]


def assemble_cores(directory, headless, java_home, seed):
    host_base = (0x43 + seed) * (1 << 32) + 0x2A00 + seed * 0x10
    ring_base = host_base + 0x80
    peer_base = 0x40003000 + seed * 0x10
    fixture = O15["Fixture"]
    host = fixture([
        (0, "mov x19,x30"),
        (4, f"mov x0,#{host_base & 0xffff:#x}"),
        (8, f"movk x0,#{host_base >> 32:#x}, LSL #32"),
        (12, f"bl {BASE + 0x20:#x}"),
        (16, "mov x30,x19"),
        (20, "mov w0,w2"),
        (24, "ret"),
        (0x20, "ldr w2,[x0,#0x4]"),
        (0x24, "str w2,[x0]"),
        (0x28, "ret"),
        (0x40, f"mov x6,#{ring_base & 0xffff:#x}"),
        (0x44, f"movk x6,#{ring_base >> 32:#x}, LSL #32"),
        (0x48, "and x3,x1,#0x3"),
        (0x4C, "lsl x3,x3,#0x2"),
        (0x50, "add x6,x6,x3"),
        (0x54, "ldr w8,[x6]"),
        (0x58, "ret"),
    ], [O15["Run"](24, "x0", "x2", host_base, struct.pack("<II", 0, 0x12300000 + seed))])
    peer = fixture([
        (0, f"ldr r1,[{BASE + 8:#x}]", "len=2"),
        (2, "ldr r0,[r1,#0x0]", "len=2"),
        (4, "str r0,[r1,#0x4]", "len=2"),
        (6, "bx lr", "len=2"),
    ], [], ((8, struct.pack("<I", peer_base)),))
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM="512M")
    if java_home:
        env.update(JAVA_HOME=str(java_home), PATH=str(java_home / "bin") + os.pathsep + env.get("PATH", ""))
    cases = [("host", "AARCH64:LE:64:v8A", host), ("peer", "ARM:LE:32:Cortex", peer)]
    references = [O15["ghidra_build"](headless, env, directory / name, language, {name: plan})
                  for name, language, plan in cases]
    return host_base, peer_base, directory / "host/host.bin", directory / "peer/peer.bin", references[0]


def varint(value):
    result = bytearray()
    while value >= 128:
        result.append((value & 127) | 128)
        value >>= 7
    result.append(value)
    return bytes(result)


def field(number, value):
    if isinstance(value, int):
        return varint(number << 3) + varint(value)
    return varint((number << 3) | 2) + varint(len(value)) + value


def payload(directory, *, delta, seed):
    size = 4096
    block = bytes([seed + 1]) * size
    base = bytes([seed + 2]) * size + bytes([seed + 3]) * size
    def digest(data):
        return hashlib.sha256(data).digest()

    def extent(first, length=1):
        return field(1, first) + field(2, length)

    if seed % 2:
        kind, blob = 8, lzma.compress(block)
    elif delta:
        kind, blob = 1, bz2.compress(block)
    else:
        kind, blob = 0, block
    op = (field(1, kind) + field(2, 0) + field(3, len(blob)) + field(6, extent(1))
          + field(7, size) + field(8, digest(blob)))
    second_blob = b""
    if delta and seed % 2:
        old = base[size:]
        begin = bytes([seed + 7]) * (size - 31) + bytes([seed + 11]) * 31
        control = bz2.compress(struct.pack("<qqq", size - 31, 31, 0))
        diff = bz2.compress(bytes((left - right) & 255 for left, right in zip(begin[:-31], old)))
        extra = bz2.compress(begin[-31:])
        second_blob = b"BSDIFF40" + struct.pack("<qqq", len(control), len(diff), size) + control + diff + extra
        op2 = (field(1, 5) + field(2, len(blob)) + field(3, len(second_blob)) + field(4, extent(1))
               + field(5, size) + field(6, extent(0)) + field(7, size) + field(8, digest(second_blob))
               + field(9, digest(old)))
    elif delta:
        begin = base[size:]
        op2 = (field(1, 4) + field(4, extent(1)) + field(5, size) + field(6, extent(0))
               + field(7, size) + field(9, digest(begin)))
    else:
        begin = bytes(size)
        op2 = field(1, 6) + field(6, extent(0)) + field(7, size)
    expected = begin + block
    part_name = f"vendor_{seed}"
    part = field(1, part_name.encode())
    if delta:
        part += field(6, field(1, len(base)) + field(2, digest(base)))
    part += field(7, field(1, len(expected)) + field(2, digest(expected))) + field(8, op) + field(8, op2)
    manifest = field(3, size) + field(12, 4 if delta else 0) + field(13, part)
    fixture = directory / ("delta.bin" if delta else "full.bin")
    fixture.write_bytes(struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0) + manifest + blob + second_blob)
    reference = directory / "base.img"
    reference.write_bytes(base)
    return fixture, reference, part_name, expected


def large_payload(directory):
    block_size = 4096
    size = 2 * 1024**3
    digest = hashlib.sha256()
    quantum = bytes(1024**2)
    for _ in range(size // len(quantum)):
        digest.update(quantum)
    expected = digest.digest()
    extent = field(1, 0) + field(2, size // block_size)
    cover = field(1, 0) + field(2, 0) + field(3, size) + field(6, extent) + field(8, expected)
    partition = field(1, b"product") + field(7, field(1, size) + field(2, expected)) + field(8, cover)
    manifest = field(3, block_size) + field(13, partition)
    path = directory / "large_payload.bin"
    header = struct.pack(">4sQQI", b"CrAU", 2, len(manifest), 0)
    with path.open("wb") as image:
        image.write(header + manifest)
        image.truncate(len(header) + len(manifest) + size)
    return path, size, digest.hexdigest()


def super_image(directory, *, seed, backup=False, sparse=False, missing_data=False):
    block = 4096
    raw = bytearray(block * 14)
    geometry = struct.pack("<II32sIII", 0x616C4467, 52, bytes(32), block, 2, block)
    geometry = geometry[:8] + hashlib.sha256(geometry).digest() + geometry[40:]
    raw[block:block + len(geometry)] = geometry
    raw[2*block:2*block + len(geometry)] = geometry
    name = f"vendor_{seed}".encode()
    offsets = (8 * block, 11 * block)
    for slot, at in enumerate(offsets):
        tables = [struct.pack("<36sIIII", name, 2, 0, 2, 0),
                  struct.pack("<QIQI", 8, 0, at // 512, 0) + struct.pack("<QIQI", 8, 1, 0, 0),
                  struct.pack("<36sIQ", b"group", 0, 0),
                  struct.pack("<QIIQ36sI", 7 * block // 512, block, 0, len(raw), b"super", 0)]
        sizes = [52, 24, 48, 64]
        descriptors = b"".join(struct.pack("<III", sum(map(len, tables[:i])),
                                               len(data) // stride, stride)
                               for i, (data, stride) in enumerate(zip(tables, sizes)))
        table = b"".join(tables)
        header = struct.pack("<IHHI32sI32s", 0x414C5030, 10, 0, 128, bytes(32),
                             len(table), hashlib.sha256(table).digest()) + descriptors
        header = header[:12] + hashlib.sha256(header).digest() + header[44:]
        meta = header + table
        for block_number in (3 + slot, 5 + slot):
            start = block_number * block
            raw[start:start + len(meta)] = meta
        raw[at:at+block] = struct.pack("<I", seed * 100 + slot) * (block // 4)
    if backup:
        raw[4 * block + 12] ^= 0x01
    path = directory / f"super-{seed}-{backup}-{sparse}-{missing_data}.img"
    if sparse:
        chunks = []
        crc = 0
        for index in range(len(raw) // block):
            chunk = raw[index * block:(index + 1) * block]
            if missing_data and index == offsets[1] // block:
                chunks.append(struct.pack("<HHII", 0xCAC3, 0, 1, 12))
                chunk = bytes(block)
            elif chunk[:4] * (block // 4) == chunk:
                chunks.append(struct.pack("<HHII", 0xCAC2, 0, 1, 16) + chunk[:4])
            else:
                chunks.append(struct.pack("<HHII", 0xCAC1, 0, 1, block + 12) + chunk)
            crc = zlib.crc32(chunk, crc)
        chunks.append(struct.pack("<HHIII", 0xCAC4, 0, 0, 16, crc))
        header = struct.pack("<IHHHHIIII", 0xED26FF3A, 1, 0, 28, 12, block,
                             len(raw) // block, len(chunks), crc)
        path.write_bytes(header + b"".join(chunks))
    else:
        path.write_bytes(raw)
    return path, (name.decode() + "_b", bytes(raw[offsets[1]:offsets[1] + block]) + bytes(block))


def avb_image(directory, *, seed, corrupt=False, footer=False):
    partition = f"vendor_{seed}".encode()
    salt = bytes([seed]) * 4
    image = bytes([seed + 6]) * 4096
    digest = hashlib.sha256(salt + image).digest()
    desc_body = struct.pack(">Q32sIIII60s", len(image), b"sha256", len(partition), len(salt),
                            len(digest), 0, bytes(60)) + partition + salt + digest
    desc_body += bytes(-len(desc_body) % 8)
    desc = struct.pack(">QQ", 2, len(desc_body)) + desc_body
    key = bytes([55, seed, 44, 11])
    aux = desc + key
    aux += bytes(-len(aux) % 64)
    header = bytearray(256)
    struct.pack_into(">4sIIQQI", header, 0, b"AVB0", 1, 0, 320, len(aux), 1)
    struct.pack_into(">10Q", header, 32, 0, 32, 32, 256, len(desc), len(key), 0, 0, 0, len(desc))
    checksum = hashlib.sha256(header + aux).digest()
    # Structure and digest oracle. The fixture's placeholder signature does not assert trust.
    vbmeta = bytes(header) + checksum + bytes([1]) * 256 + bytes(32) + aux
    if corrupt:
        vbmeta = vbmeta[:-1] + bytes([vbmeta[-1] ^ 1])
    if footer:
        foot = struct.pack(">4sIIQQQ28s", b"AVBf", 1, 0, len(image), len(image), len(vbmeta), bytes(28))
        vbmeta = image + vbmeta + foot
    path = directory / f"avb-{seed}-{corrupt}-{footer}.img"
    path.write_bytes(vbmeta)
    return path, partition.decode(), digest.hex()


def cockpit(directory, seed):
    package = f"org.example.vehicle{seed}"
    fqname = f"{package}.IVehicle"
    instance = f"lane{seed}"
    image = directory / "image"
    provider = image / f"vendor/bin/hw/vhal{seed}"
    provider.parent.mkdir(parents=True)
    source = directory / "provider.c"
    source.write_text("int read_property(unsigned int value) { return value & 63; }\n")
    subprocess.run(["clang", "--target=aarch64-none-elf", "-c", "-ffreestanding", "-O2", str(source), "-o", str(provider)],
                   check=True, capture_output=True, timeout=30)
    vintf = directory / "vintf.xml"
    vintf.write_text(f'<manifest version="2.0" type="device"><hal format="aidl"><name>{package}</name>'
                     f'<version>2</version><fqname>IVehicle/{instance}</fqname></hal></manifest>')
    init = directory / "init.rc"
    executable = "/" + str(provider.relative_to(image))
    init.write_text(f"service driveline{seed} {executable}\n    interface aidl {fqname}/{instance}\n")
    trace = directory / "binder.csv"
    trace.write_text("binder_txn_id,interface,method_name,client_process,server_process,client_ts,server_ts\n"
                     f'9,{fqname},getValues,"client,{seed}",{executable},71,82\n'
                     f'10,{fqname},getValues,other_client,other_provider,81,85\n')
    dex = directory / "client.dex"
    builder = runpy.run_path(str(ROOT / "benchmarks/n4/verify_n4_android_kotlin_r8.py"))["build_dex"]
    dex.write_bytes(builder(
        strings=["L" + fqname.replace(".", "/") + ";", "Lorg/example/Client;", "Ljava/lang/Object;",
                 "V", "getValues", "request", "VL"],
        types=[0, 1, 2, 3], protos=[(3, 3, []), (6, 3, [0])], fields=[],
        methods=[(1, 1, 5), (0, 0, 4)],
        classes=[{"type_idx": 1, "super_idx": 2,
                  "direct_methods": [(0, 9, 1, 1, 1, [0x1072, 1, 0, 0x000E])]}],
    ))
    spec = {"domains": [
        {"name": "cockpit", "vintf": [vintf.name], "init": [init.name],
         "files_root": image.name, "perfetto_binder_csv": trace.name, "clients": [dex.name]},
        {"name": "unrelated_guest", "vintf": [vintf.name], "init": []},
    ]}
    return spec, fqname, instance, provider
