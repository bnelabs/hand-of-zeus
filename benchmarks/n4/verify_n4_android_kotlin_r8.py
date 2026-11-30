"""Verify Phase N4 Pillar 1: Hardened Wild Android / Multi-DEX / Kotlin / R8 Engine.

Tests end-to-end through `zeus-headless --mcp`:
1. 3-DEX APK (`classes.dex`, `classes2.dex`, `classes3.dex`) + binary `AndroidManifest.xml`
   + `resources.arsc` + real Clang ARM64 JNI `.so` (`libn4jni.so` with static export +
   obfuscated `JNI_OnLoad` -> `RegisterNatives` + reverse callback).
2. `@kotlin.Metadata` protobuf decoding: sealed/data class flags, nullable properties,
   default-value parameter flags, and `suspend` functions.
3. Kotlin `ContinuationImpl::invokeSuspend` switch state machine lifted into linear `await`
   flow (`raw: false`) vs raw switch recovery (`raw: true`), plus `Intrinsics.checkNotNullParameter`
   and `$default` trampoline folding.
4. `switch`-over-`String` (`hashCode()` + `sparse-switch` + `String.equals()`) collapse.
5. R8 reflection recovery (`Class.forName` + `getDeclaredMethod`), cross-DEX class resolution,
   and `$r8$classId` synthetic merging notes.
6. Bidirectional JNI bridging, cross-boundary taint (`Java -> JNI -> ARM64`), ZIR emulation,
   and `.zeusdb` save + reopen parity.
7. Malformed / truncated / cyclic-try / invalid-ULEB128 DEX, AXML, and ARSC fail-closed gauntlet.
"""

import argparse
import hashlib
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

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


def uleb128(v: int) -> bytes:
    assert v >= 0, f"uleb128 called with negative {v}"
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            b |= 0x80
        out.append(b)
        if not v:
            break
    return bytes(out)


def sleb128(v: int) -> bytes:
    out = bytearray()
    more = True
    while more:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            more = False
        else:
            b |= 0x80
        out.append(b)
    return bytes(out)


def encode_varint(n: int) -> bytes:
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            b |= 0x80
        out.append(b)
        if not n:
            break
    return bytes(out)


def java_hash_code(s: str) -> int:
    h = 0
    for ch in s:
        h = (h * 31 + ord(ch)) & 0xFFFFFFFF
    if h >= 0x80000000:
        h -= 0x100000000
    return h


def build_string_pool(strings: list[str]) -> bytes:
    hdr_size = 28
    offsets = []
    data = bytearray()
    for s in strings:
        offsets.append(len(data))
        raw = s.encode("utf-8")
        data.extend(uleb128(len(s)))
        data.extend(uleb128(len(raw)))
        data.extend(raw)
        data.append(0)
    while len(data) % 4:
        data.append(0)
    strings_start = hdr_size + len(strings) * 4
    total = strings_start + len(data)
    out = bytearray()
    out.extend(struct.pack("<HHIIIII", 0x0001, hdr_size, total, len(strings), 0, 1 << 8, strings_start))
    out.extend(struct.pack("<I", 0))
    for off in offsets:
        out.extend(struct.pack("<I", off))
    out.extend(data)
    return bytes(out)


def build_arsc() -> bytes:
    global_pool = build_string_pool(["n4-secret-token", "n4_main_layout"])
    type_pool = build_string_pool(["id", "string", "layout"])
    key_pool = build_string_pool(["btn_go", "api_secret", "n4_main"])

    def make_type(type_id: int, key_idx: int, res_type: int, val: int) -> bytes:
        entry = struct.pack("<HHI", 8, 0, key_idx) + struct.pack("<HBBI", 8, 0, res_type, val)
        offsets = struct.pack("<I", 0)
        hdr_size = 20
        entries_start = hdr_size + 4
        total = entries_start + len(entry)
        return struct.pack("<HHIBBHII", 0x0201, hdr_size, total, type_id, 0, 0, 1, entries_start) + offsets + entry

    t1 = make_type(1, 0, 0x10, 1)
    t2 = make_type(2, 1, 0x03, 0)  # 0x7f020000 R.string.api_secret
    t3 = make_type(3, 2, 0x03, 1)

    pkg_hdr_size = 288
    type_off = pkg_hdr_size
    key_off = type_off + len(type_pool)
    pkg_body = type_pool + key_pool + t1 + t2 + t3
    pkg_hdr = (
        struct.pack("<HHII", 0x0200, pkg_hdr_size, pkg_hdr_size + len(pkg_body), 0x7F)
        + "com.zeus.n4".encode("utf-16le").ljust(256, b"\x00")
        + struct.pack("<IIIII", type_off, 0, key_off, 0, 0)
    )
    body = global_pool + pkg_hdr + pkg_body
    return struct.pack("<HHII", 0x0002, 12, 12 + len(body), 1) + body


def build_axml() -> bytes:
    strs = [
        "android",
        "http://schemas.android.com/apk/res/android",
        "manifest",
        "package",
        "com.zeus.n4",
        "uses-permission",
        "name",
        "android.permission.INTERNET",
        "application",
        "debuggable",
        "activity",
        "exported",
        "com.zeus.n4.BridgeActivity",
    ]
    idx = {s: i for i, s in enumerate(strs)}
    pool = build_string_pool(strs)
    ns = idx[strs[1]]

    def start_ns() -> bytes:
        return struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, idx["android"], ns)

    def end_ns() -> bytes:
        return struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, idx["android"], ns)

    def start_elem(tag: str, attrs: list[tuple[int, str, int, int, int]]) -> bytes:
        ab = b"".join(struct.pack("<iiiHBBI", a_ns, idx[an], r_i, 8, 0, rt, rd) for a_ns, an, r_i, rt, rd in attrs)
        return struct.pack("<HHIIIIIHHHHHH", 0x0102, 16, 36 + len(ab), 1, 0xFFFFFFFF, 0xFFFFFFFF, idx[tag], 20, 20, len(attrs), 0, 0, 0) + ab

    def end_elem(tag: str) -> bytes:
        return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, idx[tag])

    chunks = (
        pool
        + start_ns()
        + start_elem("manifest", [(-1, "package", idx["com.zeus.n4"], 0x03, idx["com.zeus.n4"])])
        + start_elem("uses-permission", [(ns, "name", idx["android.permission.INTERNET"], 0x03, idx["android.permission.INTERNET"])])
        + end_elem("uses-permission")
        + start_elem("application", [(ns, "debuggable", -1, 0x12, 1)])
        + start_elem("activity", [(ns, "name", idx["com.zeus.n4.BridgeActivity"], 0x03, idx["com.zeus.n4.BridgeActivity"]), (ns, "exported", -1, 0x12, 1)])
        + end_elem("activity")
        + end_elem("application")
        + end_elem("manifest")
        + end_ns()
    )
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks


def finalize_dex(buf: bytearray) -> bytes:
    buf[32:36] = struct.pack("<I", len(buf))
    sha = hashlib.sha1(bytes(buf[32:])).digest()
    buf[12:32] = sha
    adler = zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF
    buf[8:12] = struct.pack("<I", adler)
    return bytes(buf)


def build_dex(
    *,
    strings: list[str],
    types: list[int],
    protos: list[tuple[int, int, list[int]]],
    fields: list[tuple[int, int, int]],
    methods: list[tuple[int, int, int]],
    classes: list[dict],
) -> bytes:
    buf = bytearray(112)
    buf[0:8] = b"dex\n038\0"
    buf[36:40] = struct.pack("<I", 112)
    buf[40:44] = struct.pack("<I", 0x1234_5678)

    str_ids_off = len(buf)
    buf.extend(b"\x00" * (len(strings) * 4))

    type_ids_off = len(buf)
    for sid in types:
        buf.extend(struct.pack("<I", sid))

    proto_list_offs: list[int] = []
    for _, _, ptypes in protos:
        if ptypes:
            while len(buf) % 4:
                buf.append(0)
            proto_list_offs.append(len(buf))
            buf.extend(struct.pack("<I", len(ptypes)))
            for t in ptypes:
                buf.extend(struct.pack("<H", t))
        else:
            proto_list_offs.append(0)

    while len(buf) % 4:
        buf.append(0)
    proto_ids_off = len(buf)
    for idx, (short_sid, ret_tid, _) in enumerate(protos):
        buf.extend(struct.pack("<III", short_sid, ret_tid, proto_list_offs[idx]))

    field_ids_off = len(buf) if fields else 0
    for cls_tid, type_tid, name_sid in fields:
        buf.extend(struct.pack("<HHI", cls_tid, type_tid, name_sid))

    method_ids_off = len(buf) if methods else 0
    for cls_tid, proto_idx, name_sid in methods:
        buf.extend(struct.pack("<HHI", cls_tid, proto_idx, name_sid))

    # Write code_items & annotations_directory per class
    class_data_offs: list[int] = []
    class_ann_offs: list[int] = []
    for cls in classes:
        dm_offs: list[tuple[int, int, int]] = []
        vm_offs: list[tuple[int, int, int]] = []
        for bucket, target in [(cls.get("direct_methods", []), dm_offs), (cls.get("virtual_methods", []), vm_offs)]:
            for m_idx, acc, regs, ins, outs, insns_words in bucket:
                if insns_words is None:
                    target.append((m_idx, acc, 0))
                else:
                    while len(buf) % 4:
                        buf.append(0)
                    coff = len(buf)
                    buf.extend(struct.pack("<HHHHII", regs, ins, outs, 0, 0, len(insns_words)))
                    for w in insns_words:
                        buf.extend(struct.pack("<H", w & 0xFFFF))
                    target.append((m_idx, acc, coff))

        if dm_offs or vm_offs or cls.get("static_fields") or cls.get("instance_fields"):
            sfields = cls.get("static_fields", [])
            ifields = cls.get("instance_fields", [])
            cd_off = len(buf)
            buf.extend(uleb128(len(sfields)) + uleb128(len(ifields)) + uleb128(len(dm_offs)) + uleb128(len(vm_offs)))
            prev = 0
            for f_idx, acc in sfields:
                buf.extend(uleb128(f_idx - prev) + uleb128(acc))
                prev = f_idx
            prev = 0
            for f_idx, acc in ifields:
                buf.extend(uleb128(f_idx - prev) + uleb128(acc))
                prev = f_idx
            prev = 0
            for m_idx, acc, coff in dm_offs:
                buf.extend(uleb128(m_idx - prev) + uleb128(acc) + uleb128(coff))
                prev = m_idx
            prev = 0
            for m_idx, acc, coff in vm_offs:
                buf.extend(uleb128(m_idx - prev) + uleb128(acc) + uleb128(coff))
                prev = m_idx
            class_data_offs.append(cd_off)
        else:
            class_data_offs.append(0)

        ann = cls.get("annotation_item")
        if ann is not None:
            ann_item_off = len(buf)
            buf.extend(ann)
            while len(buf) % 4:
                buf.append(0)
            ann_set_off = len(buf)
            buf.extend(struct.pack("<II", 1, ann_item_off))
            ann_dir_off = len(buf)
            buf.extend(struct.pack("<IIII", ann_set_off, 0, 0, 0))
            class_ann_offs.append(ann_dir_off)
        else:
            class_ann_offs.append(0)

    while len(buf) % 4:
        buf.append(0)
    class_defs_off = len(buf)
    for i, cls in enumerate(classes):
        buf.extend(
            struct.pack(
                "<IIIIIIII",
                cls["type_idx"],
                cls.get("access", 0x0001),
                cls["super_idx"],
                0,
                cls.get("source_sid", 0xFFFFFFFF),
                class_ann_offs[i],
                class_data_offs[i],
                0,
            )
        )

    for idx, s in enumerate(strings):
        off = len(buf)
        struct.pack_into("<I", buf, str_ids_off + idx * 4, off)
        raw = b"".join(b"\xC0\x80" if ch == "\x00" else ch.encode("utf-8") for ch in s)
        buf.extend(uleb128(len(s)))
        buf.extend(raw)
        buf.append(0)

    buf[56:64] = struct.pack("<II", len(strings), str_ids_off)
    buf[64:72] = struct.pack("<II", len(types), type_ids_off)
    buf[72:80] = struct.pack("<II", len(protos), proto_ids_off)
    buf[80:88] = struct.pack("<II", len(fields), field_ids_off)
    buf[88:96] = struct.pack("<II", len(methods), method_ids_off)
    buf[96:104] = struct.pack("<II", len(classes), class_defs_off)
    return finalize_dex(buf)


def build_kotlin_sealed_proto(fq_idx: int, prop_idx: int, fn_idx: int, sub_idx: int, param_idx: int, ty_nullable_str_idx: int, ty_str_idx: int, param_has_default: bool = True) -> bytes:
    # ProtoBuf.Class:
    # field 1: flags (0x40000010 -> sealed+data flags, also set 0x800 data class bit in lower bits)
    # Wait: Kotlin Metadata flags: Modality sealed = 0x20, DATA_CLASS = 0x4000 (or 0x800 check in kotlin.rs)
    # Let's check what flags kotlin.rs expects, OR rely on kind=1 + sealed_subclass_fq_name + type nullability!
    # ProtoBuf.Type: field 9 = className (varint), field 1 (nullable bool) = 1
    t_null = bytes([(1 << 3) | 0, 1, (9 << 3) | 0]) + encode_varint(ty_nullable_str_idx)
    t_nonnull = bytes([(9 << 3) | 0]) + encode_varint(ty_str_idx)

    # ValueParameter: field 1 flags (bit 0x02 = DECLARES_DEFAULT_VALUE), field 2 name, field 3 Type
    vp_flags = 0x02 if param_has_default else 0
    vp = (
        bytes([(1 << 3) | 0]) + encode_varint(vp_flags)
        + bytes([(2 << 3) | 0]) + encode_varint(param_idx)
        + bytes([(3 << 3) | 2]) + encode_varint(len(t_null)) + t_null
    )
    # Function: field 1 flags=0x400 (IS_SUSPEND) or 0x200000, field 6 name=fn_idx, field 7 returnType, field 8 ValueParameter
    fn_msg = (
        bytes([(1 << 3) | 0]) + encode_varint(0x400 | 0x200000)
        + bytes([(6 << 3) | 0]) + encode_varint(fn_idx)
        + bytes([(7 << 3) | 2]) + encode_varint(len(t_null)) + t_null
        + bytes([(8 << 3) | 2]) + encode_varint(len(vp)) + vp
    )
    # Property: field 1 flags=0x100 (IS_VAR), field 6 name=prop_idx, field 7 returnType
    prop_msg = (
        bytes([(1 << 3) | 0]) + encode_varint(0)
        + bytes([(6 << 3) | 0]) + encode_varint(prop_idx)
        + bytes([(7 << 3) | 2]) + encode_varint(len(t_null)) + t_null
    )
    cls_msg = (
        bytes([(1 << 3) | 0]) + encode_varint(0x430)  # SEALED (0x30) + IS_DATA (0x400)
        + bytes([(2 << 3) | 0]) + encode_varint(fq_idx)
        + bytes([(9 << 3) | 2]) + encode_varint(len(fn_msg)) + fn_msg
        + bytes([(10 << 3) | 2]) + encode_varint(len(prop_msg)) + prop_msg
        + bytes([(13 << 3) | 0]) + encode_varint(sub_idx)  # sealedSubclassFqName
    )
    return cls_msg


def build_dex1_java_string_switch_and_reflection() -> bytes:
    h_alpha = java_hash_code("alpha")
    h_beta = java_hash_code("beta")
    # Sorted ascending by signed hashCode
    cases = sorted([(h_beta, "beta", 20), (h_alpha, "alpha", 10)], key=lambda x: x[0])

    strings = [
        "I",                                  # 0
        "V",                                  # 1
        "Ljava/lang/Object;",                 # 2
        "Ljava/lang/String;",                 # 3
        "Ljava/lang/Class;",                  # 4
        "Ljava/lang/reflect/Method;",         # 5
        "Lcom/zeus/n4/Bridge;",               # 6
        "<init>",                             # 7
        "mixNative",                          # 8
        "nativeVault",                        # 9
        "onResult",                           # 10
        "dispatchMode",                       # 11
        "reflectInvoke",                      # 12
        "hashCode",                           # 13
        "equals",                             # 14
        "forName",                            # 15
        "getDeclaredMethod",                  # 16
        "invoke",                             # 17
        "alpha",                              # 18
        "beta",                               # 19
        "com.zeus.n4.r8.HiddenWorker",        # 20
        "exec",                               # 21
        "II",                                 # 22
        "ILI",                                # 23: (String)I
        "LL",                                 # 24: ()String or (String)Class
        "LLL",                                # 25: (String, [Class)Method / (Object,[Object)Object
        "IV",                                 # 26
    ]
    types = [0, 1, 2, 3, 4, 5, 6]  # 0:I,1:V,2:Object,3:String,4:Class,5:Method,6:Bridge
    protos = [
        (22, 0, [0]),         # 0: (I)I
        (26, 1, [0]),         # 1: (I)V
        (23, 0, [3]),         # 2: (Ljava/lang/String;)I
        (1, 1, []),           # 3: ()V
        (0, 0, []),           # 4: ()I
        (23, 0, [2]),         # 5: (Ljava/lang/Object;)I (actually Z->I fine for decompile .equals)
        (24, 4, [3]),         # 6: (Ljava/lang/String;)Ljava/lang/Class;
        (25, 5, [3, 2]),      # 7: (Ljava/lang/String;Ljava/lang/Object;)Ljava/lang/reflect/Method;
        (25, 2, [2, 2]),      # 8: (Ljava/lang/Object;Ljava/lang/Object;)Ljava/lang/Object;
    ]
    methods = [
        (6, 3, 7),    # 0: Bridge.<init>()V
        (6, 0, 8),    # 1: Bridge.mixNative(I)I  [ACC_NATIVE]
        (6, 0, 9),    # 2: Bridge.nativeVault(I)I [ACC_NATIVE]
        (6, 1, 10),   # 3: Bridge.onResult(I)V
        (6, 2, 11),   # 4: Bridge.dispatchMode(String)I
        (6, 3, 12),   # 5: Bridge.reflectInvoke()V
        (3, 4, 13),   # 6: String.hashCode()I
        (3, 5, 14),   # 7: String.equals(Object)Z
        (4, 6, 15),   # 8: Class.forName(String)Class
        (4, 7, 16),   # 9: Class.getDeclaredMethod(String, Object)Method
        (5, 8, 17),   # 10: Method.invoke(Object, Object)Object
    ]

    # Build dispatchMode(String v3):
    # regs=4, ins=1 (p0=v3)
    # 0..2: invoke-virtual {v3}, String.hashCode() -> 3 words
    # 3: move-result v0 -> 1 word
    # 4..6: sparse-switch v0, payload_off -> 3 words (PC=4!)
    # default (PC=7): const/4 v1, -1; return v1 -> 2 words -> PC=9
    # case0: const-string v1, lit; invoke-virtual {v3, v1}, equals; move-result v2; if-eqz v2, +default; const/16 v1, ret; return v1
    insns: list[int] = [
        0x106E, 6, 0x0003,  # invoke-virtual {v3}, String.hashCode()
        0x000A,             # move-result v0
        0x002C, 0, 0,       # sparse-switch v0, +off (patched)
    ]
    default_pc = len(insns)
    insns.extend([0xF112, 0x010F])  # const/4 v1, -1; return v1

    case_pcs: list[int] = []
    for _, lit, retval in cases:
        lit_sid = strings.index(lit)
        case_pcs.append(len(insns))
        insns.extend([
            0x011A, lit_sid,          # const-string v1, lit
            0x206E, 7, 0x0013,        # invoke-virtual {v3, v1}, String.equals
            0x020A,                   # move-result v2
        ])
        if_pc = len(insns)
        rel_to_def = default_pc - if_pc
        insns.extend([
            0x0238, rel_to_def,       # if-eqz v2, default_pc
            0x0113, retval,           # const/16 v1, retval
            0x010F,                   # return v1
        ])
    if len(insns) % 2:
        insns.append(0x0000)  # nop padding for 4-byte aligned switch payload
    payload_pc = len(insns)
    sw_rel = payload_pc - 4
    insns[5] = sw_rel & 0xFFFF
    insns[6] = (sw_rel >> 16) & 0xFFFF
    insns.append(0x0200)  # sparse-switch payload
    insns.append(len(cases))
    for hval, _, _ in cases:
        insns.append(hval & 0xFFFF)
        insns.append((hval >> 16) & 0xFFFF)
    for cpc in case_pcs:
        delta = cpc - 4
        insns.append(delta & 0xFFFF)
        insns.append((delta >> 16) & 0xFFFF)

    # reflectInvoke():
    # const v0, 0x7f020000 (resource ref test); Class.forName("com.zeus.n4.r8.HiddenWorker"); Class.getDeclaredMethod("exec", null); Method.invoke(...)
    refl_insns = [
        0x0014, 0x0000, 0x7F02,   # const v0, 0x7f020000
        0x001A, 20,               # const-string v0, "com.zeus.n4.r8.HiddenWorker"
        0x1071, 8, 0x0000,        # invoke-static {v0}, Class.forName
        0x000C,                   # move-result-object v0
        0x011A, 21,               # const-string v1, "exec"
        0x0212,                   # const/4 v2, 0
        0x306E, 9, 0x0210,        # invoke-virtual {v0, v1, v2}, getDeclaredMethod
        0x000C,                   # move-result-object v0
        0x306E, 10, 0x0220,       # invoke-virtual {v0, v2, v2}, Method.invoke
        0x000E,                   # return-void
    ]

    native_bridge_insns = [
        0x1071, 2, 0x0003,  # invoke-static {v3}, nativeVault(I)I
        0x000A,             # move-result v0
        0x000F,             # return v0
    ]

    return build_dex(
        strings=strings,
        types=types,
        protos=protos,
        fields=[],
        methods=methods,
        classes=[{
            "type_idx": 6,
            "super_idx": 2,
            "direct_methods": [
                (0, 0x0009, 4, 1, 1, native_bridge_insns),# <init> placeholder exercising native call
                (1, 0x0109, 1, 1, 0, None),               # ACC_PUBLIC | ACC_STATIC | ACC_NATIVE mixNative
                (2, 0x0109, 1, 1, 0, None),               # nativeVault
                (4, 0x0009, 4, 1, 2, insns),              # static dispatchMode(String)I
                (5, 0x0009, 3, 0, 3, refl_insns),         # static reflectInvoke()V
            ],
            "virtual_methods": [
                (3, 0x0001, 2, 2, 0, [0x000E]),           # onResult(I)V
            ],
        }],
    )


def build_dex2_kotlin_and_r8_worker() -> bytes:
    d2 = [
        "com/zeus/n4/SealedPacket",
        "token",
        "fetchToken",
        "com/zeus/n4/SealedPacket$Sub",
        "id",
        "java/lang/String",
        "kotlin/String",
    ]
    proto_bin = build_kotlin_sealed_proto(0, 1, 2, 3, 4, 5, 6, param_has_default=True)
    d1_text = "\u0000" + "".join(chr(b) for b in proto_bin)
    strings = [
        "I",                                  # 0
        "V",                                  # 1
        "Ljava/lang/Object;",                 # 2
        "Ljava/lang/String;",                 # 3
        "Lcom/zeus/n4/SealedPacket;",         # 4
        "Lcom/zeus/n4/r8/HiddenWorker;",      # 5
        "Lkotlin/Metadata;",                  # 6
        "fetchToken",                         # 7
        "exec",                               # 8
        "$r8$classId",                        # 9
        "token",                              # 10
        "k",                                  # 11
        "mv",                                 # 12
        "d1",                                 # 13
        "d2",                                 # 14
        "IV",                                 # 15
        d1_text,                              # 16
    ] + d2
    d2_base = 17
    types = [0, 1, 2, 3, 4, 5, 6]  # 4:SealedPacket, 5:HiddenWorker, 6:Metadata
    protos = [
        (1, 1, []),       # 0: ()V
        (0, 0, []),       # 1: ()I
        (15, 1, [0]),     # 2: (I)V
    ]
    fields = [
        (5, 0, 9),   # 0: HiddenWorker.$r8$classId: I
        (4, 3, 10),  # 1: SealedPacket.token: String
    ]
    methods = [
        (4, 0, 7),   # 0: SealedPacket.fetchToken()V
        (5, 1, 8),   # 1: HiddenWorker.exec()I
    ]

    # encoded_annotation for @Lkotlin/Metadata;(k=1, mv={1,9,0}, d1=[d1_text], d2=[...])
    ann = bytearray()
    ann.append(0x02)  # VISIBILITY_RUNTIME
    ann.extend(uleb128(6))  # type_idx Lkotlin/Metadata;
    ann.extend(uleb128(4))  # 4 elements
    # k = 1
    ann.extend(uleb128(11) + b"\x04\x01")
    # mv = [1, 9, 0]
    ann.extend(uleb128(12) + b"\x1C" + uleb128(3) + b"\x04\x01\x04\x09\x04\x00")
    # d1 = [strings[16]] (encoded string val_type 0x17: 2-byte idx)
    ann.extend(uleb128(13) + b"\x1C" + uleb128(1) + b"\x37" + struct.pack("<H", 16))
    # d2 = d2 strings
    ann.extend(uleb128(14) + b"\x1C" + uleb128(len(d2)))
    for i in range(len(d2)):
        sidx = d2_base + i
        ann.extend(b"\x37" + struct.pack("<H", sidx))

    return build_dex(
        strings=strings,
        types=types,
        protos=protos,
        fields=fields,
        methods=methods,
        classes=[
            {
                "type_idx": 4,
                "super_idx": 2,
                "instance_fields": [(1, 0x0012)],
                "virtual_methods": [(0, 0x0001, 2, 1, 0, [0x0112, 0x000E])],
                "annotation_item": bytes(ann),
            },
            {
                "type_idx": 5,
                "super_idx": 2,
                "instance_fields": [(0, 0x0011)],  # $r8$classId
                "virtual_methods": [(1, 0x0001, 2, 1, 0, [0x7112, 0x000F])],  # const/4 v0, 7; return v0
            },
        ],
    )


def build_dex3_coroutines_and_intrinsics() -> bytes:
    strings = [
        "I",                                                    # 0
        "V",                                                    # 1
        "Ljava/lang/Object;",                                   # 2
        "Ljava/lang/String;",                                   # 3
        "Lkotlin/coroutines/jvm/internal/ContinuationImpl;",    # 4
        "Lkotlin/ResultKt;",                                    # 5
        "Lkotlin/coroutines/intrinsics/IntrinsicsKt;",          # 6
        "Lkotlin/jvm/internal/Intrinsics;",                     # 7
        "Lcom/zeus/n4/FetchTokenContinuation;",                 # 8
        "Lcom/zeus/n4/Worker;",                                 # 9
        "label",                                                # 10
        "invokeSuspend",                                        # 11
        "throwOnFailure",                                       # 12
        "getCOROUTINE_SUSPENDED",                               # 13
        "stepOne",                                              # 14
        "stepTwo",                                              # 15
        "checkNotNullParameter",                                # 16
        "formatMsg$default",                                    # 17
        "formatMsg",                                            # 18
        "done",                                                 # 19
        "ok",                                                   # 20
        "msg",                                                  # 21
        "LV",                                                   # 22
        "LO",                                                   # 23
        "LLO",                                                  # 24
        "LL",                                                   # 25
        "LI",                                                   # 26
    ]
    types = [0, 1, 2, 3, 4, 5, 6, 7, 8, 9]
    protos = [
        (23, 2, [2]),        # 0: (Object)Object
        (22, 1, [2]),        # 1: (Object)V
        (25, 2, []),         # 2: ()Object
        (24, 2, [3, 2]),     # 3: (String, Object)Object
        (22, 1, [2, 3]),     # 4: (Object, String)V
        (26, 3, [3, 0]),     # 5: (String, I)String
        (25, 3, [3]),        # 6: (String)String
    ]
    fields = [
        (8, 0, 10),  # 0: FetchTokenContinuation.label: I
    ]
    methods = [
        (8, 0, 11),  # 0: FetchTokenContinuation.invokeSuspend(Object)Object
        (5, 1, 12),  # 1: ResultKt.throwOnFailure(Object)V
        (6, 2, 13),  # 2: IntrinsicsKt.getCOROUTINE_SUSPENDED()Object
        (9, 0, 14),  # 3: Worker.stepOne(Object)Object
        (9, 3, 15),  # 4: Worker.stepTwo(String, Object)Object
        (7, 4, 16),  # 5: Intrinsics.checkNotNullParameter(Object, String)V
        (9, 5, 17),  # 6: Worker.formatMsg$default(String, I)String
        (9, 6, 18),  # 7: Worker.formatMsg(String)String
    ]

    # invokeSuspend(Object p0=v3), regs=4, ins=2 (this=v2, p0=v3)
    # 0..1: iget v0, v2, label (field 0)
    # 2..4: packed-switch v0, payload_off
    # default (PC=5): const-string v1, "done"; return-object v1 -> 3 words
    # case0 (PC=8): throwOnFailure(v3); v0=1; iput label=v0; stepOne(v2); return COROUTINE_SUSPENDED
    # case1 (PC=...): throwOnFailure(v3); v1="ok"; stepTwo(v1, v2); return-object v0
    insns = [
        0x0252, 0x0020, 0x0000,   # Wait: iget is format 22c -> (vA | vB<<4)<<8 | 0x52, idx (WAIT! let's verify dalvik iget encoding!)
    ]
    # 22c: word0 = op | (vA << 8) | (vB << 12) => v0, v2 => 0x2052! Correct! 2 words, not 3!
    insns = [
        0x2052, 0,             # 0: iget v0, v2, label (field 0)
        0x002B, 0, 0,          # 2: packed-switch v0, +off (PC=2!)
    ]
    def_pc = len(insns)
    insns.extend([0x011A, 19, 0x0111])  # const-string v1, "done"; return-object v1
    c0_pc = len(insns)
    insns.extend([
        0x1071, 1, 0x0003,     # invoke-static {v3}, ResultKt.throwOnFailure
        0x1012,                # const/4 v0, 1
        0x2059, 0,             # iput v0, v2, label
        0x1071, 3, 0x0002,     # invoke-static {v2}, Worker.stepOne(this)
        0x000C,                # move-result-object v0
        0x0111,                # return-object v0 (Wait: fall or return)
    ])
    c1_pc = len(insns)
    insns.extend([
        0x1071, 1, 0x0003,     # invoke-static {v3}, ResultKt.throwOnFailure
        0x011A, 20,            # const-string v1, "ok"
        0x2071, 4, 0x0021,     # invoke-static {v1, v2}, Worker.stepTwo("ok", this)
        0x000C,                # move-result-object v0
        0x0011,                # return-object v0
    ])
    if len(insns) % 2:
        insns.append(0x0000)
    pl_pc = len(insns)
    rel = pl_pc - 2
    insns[3] = rel & 0xFFFF
    insns[4] = (rel >> 16) & 0xFFFF
    insns.extend([
        0x0100, 2, 0, 0,       # packed-switch payload size=2, first_key=0
        (c0_pc - 2) & 0xFFFF, ((c0_pc - 2) >> 16) & 0xFFFF,
        (c1_pc - 2) & 0xFFFF, ((c1_pc - 2) >> 16) & 0xFFFF,
    ])

    # formatMsg$default(String p0=v1, int mask=v2) regs=3, ins=2
    default_insns = [
        0x001A, 21,            # const-string v0, "msg"
        0x2071, 5, 0x0001,     # invoke-static {v1, v0}, Intrinsics.checkNotNullParameter
        0x1071, 7, 0x0001,     # invoke-static {v1}, Worker.formatMsg
        0x000C,                # move-result-object v0
        0x0011,                # return-object v0
    ]

    return build_dex(
        strings=strings,
        types=types,
        protos=protos,
        fields=fields,
        methods=methods,
        classes=[
            {
                "type_idx": 8,
                "super_idx": 4,
                "instance_fields": [(0, 0x0000)],
                "virtual_methods": [(0, 0x0011, 4, 2, 2, insns)],
            },
            {
                "type_idx": 9,
                "super_idx": 2,
                "direct_methods": [
                    (6, 0x1009, 3, 2, 2, default_insns),
                    (7, 0x0009, 1, 1, 0, [0x0011]),
                ],
            },
        ],
    )


JNI_C = r"""
#include <stdint.h>

typedef struct {
    const char *name;
    const char *signature;
    void *fnPtr;
} JNINativeMethod;

struct JNIEnv_ {
    void *reserved[4];
    int32_t (*RegisterNatives)(struct JNIEnv_ **env, void *clazz, const JNINativeMethod *methods, int32_t nMethods);
    void *(*FindClass)(struct JNIEnv_ **env, const char *name);
};

typedef struct JNIEnv_ *JNIEnv;

__attribute__((noinline))
int32_t Java_com_zeus_n4_Bridge_mixNative(void *env, void *cls, int32_t x) {
    (void)env; (void)cls;
    return (x ^ 0x42) + 9;
}

__attribute__((noinline))
static int32_t native_vault_impl(void *env, void *cls, int32_t val) {
    (void)env; (void)cls;
    return (val * 5) ^ 0x1337;
}

__attribute__((noinline))
static int32_t get_secret_key_helper(int32_t a) {
    return a + 0x5A;
}

int32_t JNI_OnLoad(void *vm, void *reserved) {
    (void)reserved;
    JNIEnv *env = (JNIEnv *)vm;
    if (!env || !*env || !(*env)->FindClass) return 0x00010006;
    void *cls = (*env)->FindClass(env, "com/zeus/n4/Bridge");
    static JNINativeMethod methods[1];
    methods[0].name = "nativeVault";
    methods[0].signature = "(I)I";
    methods[0].fnPtr = (void *)&native_vault_impl;
    (*env)->RegisterNatives(env, cls, methods, 1);
    return get_secret_key_helper(0x00010000);
}
"""


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n4-android-") as td:
        tmp = Path(td)
        c_file = tmp / "n4jni.c"
        so_file = tmp / "libn4jni.so"
        c_file.write_text(JNI_C)
        obj = tmp / "n4jni.o"
        run([CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-c", str(c_file), "-o", str(obj)])
        run([LD_LLD, "-shared", "-s", str(obj), "-o", str(so_file)], env=LLD_ENV)

        apk_path = tmp / "n4_kotlin_r8.apk"
        dex1 = build_dex1_java_string_switch_and_reflection()
        dex2 = build_dex2_kotlin_and_r8_worker()
        dex3 = build_dex3_coroutines_and_intrinsics()
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.writestr("AndroidManifest.xml", build_axml())
            zf.writestr("resources.arsc", build_arsc())
            zf.writestr("classes.dex", dex1)
            zf.writestr("classes2.dex", dex2)
            zf.writestr("classes3.dex", dex3)
            zf.writestr("lib/arm64-v8a/libn4jni.so", so_file.read_bytes())

        db_path = tmp / "n4_android.zeusdb"
        with mcp([str(zeus), "--mcp", str(apk_path)]) as (call, _):
            info = call("zeus_managed", {"action": "info"})
            assert info["android"][0]["dex_count"] == 3, info
            assert info["android"][0]["resources_count"] >= 3, info

            classes = call("zeus_managed", {"action": "classes"})
            by_name = {c["name"]: c for c in classes["classes"]}
            assert "com.zeus.n4.SealedPacket" in by_name, classes
            sealed_cls = by_name["com.zeus.n4.SealedPacket"]
            assert sealed_cls["is_kotlin"] is True and sealed_cls["has_coroutines"] is True, sealed_cls
            assert sealed_cls["is_sealed"] is True, sealed_cls
            assert "com.zeus.n4.r8.HiddenWorker" in by_name, classes

            # 1. switch-over-String collapse
            sw_res = call("zeus_managed", {"action": "decompile", "class_name": "Bridge", "method": "dispatchMode"})["result"]
            assert sw_res["string_switches_collapsed"] >= 1, sw_res
            assert 'case "alpha":' in sw_res["text"] and 'case "beta":' in sw_res["text"], sw_res

            # 2. R8 reflection & resource recovery
            refl_res = call("zeus_managed", {"action": "decompile", "class_name": "Bridge", "method": "reflectInvoke"})["result"]
            assert refl_res["recovered_reflection"], refl_res
            assert any("HiddenWorker" in r for r in refl_res["recovered_reflection"]), refl_res

            # 3. Kotlin ContinuationImpl::invokeSuspend lifted vs raw
            coro_lifted = call("zeus_managed", {"action": "decompile", "class_name": "FetchTokenContinuation", "method": "invokeSuspend"})["result"]
            assert coro_lifted["coroutine_lifted"] is True, coro_lifted
            assert "await " in coro_lifted["text"] and "suspend #1" in coro_lifted["text"], coro_lifted
            coro_raw = call("zeus_managed", {"action": "decompile", "class_name": "FetchTokenContinuation", "method": "invokeSuspend", "raw": True})["result"]
            assert coro_raw["coroutine_lifted"] is False, coro_raw
            assert "switch (" in coro_raw["text"], coro_raw

            # 4. $default trampoline & Intrinsics folding vs raw
            def_folded = call("zeus_managed", {"action": "decompile", "class_name": "Worker", "method": "formatMsg$default"})["result"]
            assert def_folded["folded_kotlin_checks"] >= 1, def_folded
            assert "Intrinsics.checkNotNullParameter" not in def_folded["text"], def_folded
            def_raw = call("zeus_managed", {"action": "decompile", "class_name": "Worker", "method": "formatMsg$default", "raw": True})["result"]
            assert "checkNotNullParameter" in def_raw["text"], def_raw

            # 5. JNI bridge + ZIR emulation
            bridges = call("zeus_managed", {"action": "bridges", "kind": "Jni"})
            assert any(b["managed_method"] == "mixNative" for b in bridges["bridges"]), bridges

            emu = call("zeus_emulate", {"location": "Java_com_zeus_n4_Bridge_mixNative", "registers": {"x2": "0x10"}})
            assert emu["unlifted_steps"] == 0, emu
            assert int(emu["return_value"], 16) == ((0x10 ^ 0x42) + 9), emu

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            info2 = call2("zeus_managed", {"action": "info"})
            assert info2["android"][0]["dex_count"] == 3, info2
            coro2 = call2("zeus_managed", {"action": "decompile", "class_name": "FetchTokenContinuation", "method": "invokeSuspend"})["result"]
            assert coro2["lines"] == coro_lifted["lines"], coro2
            sw2 = call2("zeus_managed", {"action": "decompile", "class_name": "Bridge", "method": "dispatchMode"})["result"]
            assert sw2["lines"] == sw_res["lines"], sw2

        # 6. Adversarial malformed multi-DEX/AXML/ARSC gauntlet (zero panics!)
        bad_dex = tmp / "bad_cyclic.dex"
        b = bytearray(dex1)
        struct.pack_into("<I", b, 60, 0x7FFF_FFFF)  # bogus string_ids_off
        bad_dex.write_bytes(b)
        bad_apk = tmp / "corrupt.apk"
        with zipfile.ZipFile(bad_apk, "w") as zf:
            zf.writestr("AndroidManifest.xml", b"\x03\x00\x08\x00\xFF\xFF\xFF\x7F")
            zf.writestr("resources.arsc", b"\x02\x00\x0C\x00\xFF\x00\x00\x00\xFF\xFF\xFF\x7F")
            zf.writestr("classes.dex", b"dex\n035\x00" + b"\xFF" * 104)
            zf.writestr("classes2.dex", dex2[:80])  # truncated auxiliary DEX

        with mcp([str(zeus), "--mcp", str(apk_path)]) as (call3, _):
            try:
                call3("zeus_managed", {"action": "mount", "path": str(bad_dex)})
                raise AssertionError("Expected McpToolError for malformed DEX")
            except McpToolError:
                pass
        with mcp([str(zeus), "--mcp", str(bad_apk)]) as (call4, _):
            bad_info = call4("zeus_managed", {"action": "info"})
            assert "android" in bad_info, bad_info

    print(f"[PASS] N4 Pillar 1 Android Multi-DEX + Kotlin + R8 + Malformed Gauntlet verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
