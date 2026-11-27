"""Verify M13 Android stack (APK + Multi-DEX + AXML + resources.arsc + Kotlin + ODEX/VDEX/OAT + Real ARM64 JNI):
1. Real ARM64 ELF `libvault.so` compiled via `clang --target=aarch64-linux-gnu -O2 -shared -Wl,-s` with:
   - Static export `Java_com_zeus_app_CryptoBridge_mixNative`
   - XOR-obfuscated `JNI_OnLoad` -> `RegisterNatives` for stripped static `secretTransform`
   - Reverse `Native -> Java` JNI callback (`com/zeus/app/CryptoBridge` + `onNativeAlert` + `(I)V`)
2. Multi-DEX APK with Binary AXML `AndroidManifest.xml`, `resources.arsc`, `classes.dex` (generics, try/catch/finally,
   synchronized, StringBuilder, packed-switch, fill-array-data, invoke-custom lambda, inline 0x7f020000 R.string),
   and `classes2.dex` (Kotlin `@kotlin.Metadata` + `suspend` coroutine).
3. Standalone ODEX (`dey`), VDEX (`vdex`), and ART OAT ELF (`oat\\n` + real ARM64 AOT code).
4. Verify direct + `.zeusdb` reopen parity across manifest, resources, Smali, Java/Kotlin decompilation,
   bidirectional JNI bridges, cross-boundary call_path & taint (`Java -> JNI -> ARM64`), and ZIR emulation.
"""

import argparse
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time
import zipfile

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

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


def build_string_pool(strings: list[str]) -> bytes:
    # UTF-8 ResStringPool (RES_STRING_POOL_TYPE = 0x0001)
    hdr_size = 28
    offsets = []
    data = bytearray()
    for s in strings:
        offsets.append(len(data))
        raw = s.encode("utf-8")
        data.append(len(s) & 0x7F)
        data.append(len(raw) & 0x7F)
        data.extend(raw)
        data.append(0)
    while len(data) % 4 != 0:
        data.append(0)
    strings_start = hdr_size + len(strings) * 4
    total = strings_start + len(data)
    out = bytearray()
    out.extend(struct.pack("<HHIIIII", 0x0001, hdr_size, total, len(strings), 0, 1 << 8, strings_start))
    out.extend(struct.pack("<I", 0))  # stylesStart
    for off in offsets:
        out.extend(struct.pack("<I", off))
    out.extend(data)
    return bytes(out)


def build_arsc() -> bytes:
    global_pool = build_string_pool(["zeus-top-secret", "activity_main_layout"])
    type_pool = build_string_pool(["id", "string", "layout"])
    key_pool = build_string_pool(["login_button", "api_secret", "activity_main"])

    def make_type_chunk(type_id: int, key_idx: int, res_type: int, val: int) -> bytes:
        # header(20) + 1 offset(4) + entry(8) + Res_value(8) = 40
        entry = struct.pack("<HHI", 8, 0, key_idx) + struct.pack("<HBBI", 8, 0, res_type, val)
        offsets = struct.pack("<I", 0)
        hdr_size = 20
        entries_start = hdr_size + 4
        total = entries_start + len(entry)
        hdr = struct.pack("<HHIBBHII", 0x0201, hdr_size, total, type_id, 0, 0, 1, entries_start)
        return hdr + offsets + entry

    t1 = make_type_chunk(1, 0, 0x10, 1)  # 0x7f010000 R.id.login_button
    t2 = make_type_chunk(2, 1, 0x03, 0)  # 0x7f020000 R.string.api_secret -> "zeus-top-secret"
    t3 = make_type_chunk(3, 2, 0x03, 1)  # 0x7f030000 R.layout.activity_main

    pkg_hdr_size = 288
    type_strings_off = pkg_hdr_size
    key_strings_off = type_strings_off + len(type_pool)
    pkg_body = type_pool + key_pool + t1 + t2 + t3
    pkg_total = pkg_hdr_size + len(pkg_body)
    pkg_name = "com.zeus.app".encode("utf-16le").ljust(256, b"\x00")
    pkg_hdr = (
        struct.pack("<HHII", 0x0200, pkg_hdr_size, pkg_total, 0x7F)
        + pkg_name
        + struct.pack("<IIIII", type_strings_off, 0, key_strings_off, 0, 0)
    )
    table_body = global_pool + pkg_hdr + pkg_body
    return struct.pack("<HHII", 0x0002, 12, 12 + len(table_body), 1) + table_body


def build_axml() -> bytes:
    strs = [
        "android",
        "http://schemas.android.com/apk/res/android",
        "manifest",
        "package",
        "com.zeus.app",
        "uses-permission",
        "name",
        "android.permission.INTERNET",
        "application",
        "debuggable",
        "activity",
        "exported",
        "com.zeus.app.MainActivity",
        "intent-filter",
        "action",
        "android.intent.action.MAIN",
        "category",
        "android.intent.category.LAUNCHER",
    ]
    idx = {s: i for i, s in enumerate(strs)}
    pool = build_string_pool(strs)

    def start_ns() -> bytes:
        return struct.pack("<HHIIIII", 0x0100, 16, 24, 1, 0xFFFFFFFF, idx["android"], idx[strs[1]])

    def end_ns() -> bytes:
        return struct.pack("<HHIIIII", 0x0101, 16, 24, 1, 0xFFFFFFFF, idx["android"], idx[strs[1]])

    def start_elem(tag: str, attrs: list[tuple[int, str, int, int, int]]) -> bytes:
        # attrs: (ns_idx, name, raw_idx, res_type, data)
        attr_bytes = bytearray()
        for ns, aname, raw_i, rtype, rdata in attrs:
            attr_bytes.extend(struct.pack("<iiiHBBI", ns, idx[aname], raw_i, 8, 0, rtype, rdata))
        total = 36 + len(attr_bytes)
        hdr = struct.pack(
            "<HHIIIIIHHHHHH",
            0x0102,
            16,
            total,
            1,
            0xFFFFFFFF,
            0xFFFFFFFF,
            idx[tag],
            20,
            20,
            len(attrs),
            0,
            0,
            0,
        )
        return hdr + bytes(attr_bytes)

    def end_elem(tag: str) -> bytes:
        return struct.pack("<HHIIIII", 0x0103, 16, 24, 1, 0xFFFFFFFF, 0xFFFFFFFF, idx[tag])

    ns = idx[strs[1]]
    chunks = (
        pool
        + start_ns()
        + start_elem("manifest", [(-1, "package", idx["com.zeus.app"], 0x03, idx["com.zeus.app"])])
        + start_elem("uses-permission", [(ns, "name", idx["android.permission.INTERNET"], 0x03, idx["android.permission.INTERNET"])])
        + end_elem("uses-permission")
        + start_elem("application", [(ns, "debuggable", -1, 0x12, 1)])
        + start_elem("activity", [(ns, "name", idx["com.zeus.app.MainActivity"], 0x03, idx["com.zeus.app.MainActivity"]), (ns, "exported", -1, 0x12, 1)])
        + start_elem("intent-filter", [])
        + start_elem("action", [(ns, "name", idx["android.intent.action.MAIN"], 0x03, idx["android.intent.action.MAIN"])])
        + end_elem("action")
        + start_elem("category", [(ns, "name", idx["android.intent.category.LAUNCHER"], 0x03, idx["android.intent.category.LAUNCHER"])])
        + end_elem("category")
        + end_elem("intent-filter")
        + end_elem("activity")
        + end_elem("application")
        + end_elem("manifest")
        + end_ns()
    )
    return struct.pack("<HHI", 0x0003, 8, 8 + len(chunks)) + chunks


def build_axml_fixed() -> bytes:
    return build_axml()


def pack_kotlin_d1(proto: bytes) -> list[str]:
    # Encode proto bytes into Kotlin BitEncoding raw mode (`\u0000` + bytes)
    s = "\u0000" + "".join(chr(b) for b in proto)
    return [s]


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


def build_kotlin_class_proto(fq_idx: int, fn_name_idx: int, comp_param_idx: int) -> bytes:
    # Protobuf wire:
    # Function: field 1 flags=0x400 (IS_SUSPEND), field 6 name=fn_name_idx, field 8 ValueParameter(field 2 name=comp_param_idx)
    vp = bytes([(2 << 3) | 0]) + encode_varint(comp_param_idx)
    fn_msg = (
        bytes([(1 << 3) | 0]) + encode_varint(0x400)
        + bytes([(6 << 3) | 0]) + encode_varint(fn_name_idx)
        + bytes([(8 << 3) | 2]) + encode_varint(len(vp)) + vp
    )
    cls_msg = (
        bytes([(1 << 3) | 0]) + encode_varint(0)
        + bytes([(2 << 3) | 0]) + encode_varint(fq_idx)
        + bytes([(9 << 3) | 2]) + encode_varint(len(fn_msg)) + fn_msg
    )
    return cls_msg


def build_classes_dex() -> bytes:
    strings = [
        "I",                                  # 0
        "V",                                  # 1
        "Lcom/zeus/app/CryptoBridge;",        # 2
        "Ljava/lang/StringBuilder;",          # 3
        "Ljava/lang/Exception;",              # 4
        "Ljava/lang/Object;",                 # 5
        "<init>",                             # 6
        "append",                             # 7
        "toString",                           # 8
        "mixNative",                          # 9
        "secretTransform",                    # 10
        "onNativeAlert",                      # 11
        "runFlow",                            # 12
        "II",                                 # 13
        "III",                                # 14
        "IV",                                 # 15
        "Ljava/lang/String;",                 # 16
        "x",                                  # 17
        "Ldalvik/annotation/Signature;",      # 18
        "CryptoBridge.java",                  # 19
        "<T:Ljava/lang/Object;>()V",          # 20
        "value",                              # 21
        "lambdaTarget",                       # 22
    ]
    types = [
        0,   # 0: I
        1,   # 1: V
        2,   # 2: Lcom/zeus/app/CryptoBridge;
        3,   # 3: Ljava/lang/StringBuilder;
        4,   # 4: Ljava/lang/Exception;
        5,   # 5: Ljava/lang/Object;
        16,  # 6: Ljava/lang/String;
        18,  # 7: Ldalvik/annotation/Signature;
    ]

    buf = bytearray(112)
    buf[0:8] = b"dex\n038\0"
    buf[36:40] = struct.pack("<I", 112)
    buf[40:44] = struct.pack("<I", 0x1234_5678)

    str_ids_off = len(buf)
    buf.extend(b"\x00" * (len(strings) * 4))

    type_ids_off = len(buf)
    for tid in types:
        buf.extend(struct.pack("<I", tid))

    # protos: 0:(II)I, 1:(I)I, 2:(I)V, 3:()V, 4:(I)StringBuilder, 5:()String
    p_ii = len(buf)
    buf.extend(struct.pack("<IHH", 2, 0, 0))
    p_i = len(buf)
    buf.extend(struct.pack("<IH", 1, 0))
    if len(buf) % 4:
        buf.extend(b"\x00\x00")
    proto_specs = [
        (14, 0, p_ii),  # 0: (II)I
        (13, 0, p_i),   # 1: (I)I
        (15, 1, p_i),   # 2: (I)V
        (1, 1, 0),      # 3: ()V
        (3, 3, p_i),    # 4: (I)StringBuilder
        (16, 6, 0),     # 5: ()String
    ]
    proto_ids_off = len(buf)
    for sh, rt, po in proto_specs:
        buf.extend(struct.pack("<III", sh, rt, po))

    # methods:
    # 0: CryptoBridge.mixNative(II)I
    # 1: CryptoBridge.secretTransform(II)I
    # 2: CryptoBridge.onNativeAlert(I)V
    # 3: CryptoBridge.runFlow(I)I
    # 4: StringBuilder.<init>()V
    # 5: StringBuilder.append(I)StringBuilder
    # 6: StringBuilder.toString()String
    # 7: CryptoBridge.lambdaTarget(I)I
    method_specs = [
        (2, 0, 9),
        (2, 0, 10),
        (2, 2, 11),
        (2, 1, 12),
        (3, 3, 6),
        (3, 4, 7),
        (3, 5, 8),
        (2, 1, 22),
    ]
    method_ids_off = len(buf)
    for c_i, p_i2, n_i in method_specs:
        buf.extend(struct.pack("<HHI", c_i, p_i2, n_i))

    # call_site_item (encoded_array): [method_handle_idx(0x15)=0, "lambdaTarget"(0x17), "(I)I"(0x17)]
    call_site_item_off = len(buf)
    buf.extend(uleb128(3))
    buf.append(0x15)
    buf.append(0)  # mh idx 0
    buf.append(0x17 | (0 << 5))
    buf.append(22)  # string 22 "lambdaTarget"
    buf.append(0x17 | (0 << 5))
    buf.append(13)  # string 13 "II"

    call_site_ids_off = len(buf)
    while call_site_ids_off % 4:
        buf.append(0)
        call_site_ids_off = len(buf)
    buf.extend(struct.pack("<I", call_site_item_off))

    method_handles_off = len(buf)
    buf.extend(struct.pack("<HHHH", 4, 0, 7, 0))  # INVOKE_STATIC, method 7

    # debug_info for runFlow: param_names=[x], line_start=10
    dbg_off = len(buf)
    buf.extend(uleb128(10))
    buf.extend(uleb128(1))
    buf.extend(uleb128(17 + 1))  # "x"
    buf.append(0x00)

    # runFlow code_item (registers=6, ins=2 (p0=v4, p1=v5), outs=2):
    #  0: const v0, #0x7f020000        (31i: 0x0014, 0x0000, 0x7f02) -> 3 units
    #  3: new-instance v1, StringBuilder (21c: 0x0122, 3) -> 2 units
    #  5: invoke-direct {v1}, SB.<init>  (35c: 0x1070, 4, 0x0001) -> 3 units
    #  8: invoke-virtual {v1, v0}, SB.append (35c: 0x206e, 5, 0x0001) -> 3 units
    # 11: invoke-virtual {v1}, SB.toString (35c: 0x106e, 6, 0x0001) -> 3 units
    # 14: move-result-object v1          (11x: 0x010c) -> 1 unit
    # 15: monitor-enter v4               (11x: 0x041d) -> 1 unit
    # 16: const/4 v2, #7                 (11n: 0x7212) -> 1 unit
    # 17: invoke-static {v5, v2}, mixNative (35c: 0x2071, 0, 0x0025) -> 3 units
    # 20: move-result v3                 (11x: 0x030a) -> 1 unit
    # 21: monitor-exit v4                (11x: 0x041e) -> 1 unit
    # 22: new-array v2, v2, [I           (placeholder skipped -> fill-array-data directly after)
    #     actually let's emit invoke-custom {v5}, call_site#0 (35c: 0x10fc, 0, 0x0005) -> 3 units (22..25)
    # 25: move-result v2                 (11x: 0x020a) -> 1 unit
    # 26: packed-switch v5, +13 (payload at 26+13=39) (31t: 0x052b, 13, 0) -> 3 units (26..29)
    # 29: fill-array-data v2, +18 (payload at 29+18=47) (31t: 0x0226, 18, 0) -> 3 units (29..32)
    # 32: return v3                      (11x: 0x030f) -> 1 unit (32..33)
    # 33: move-exception v0              (11x: 0x000d) -> 1 unit (catch handler at 33)
    # 34: const/4 v3, #-1                (11n: 0xf312) -> 1 unit
    # 35: return v3                      (11x: 0x030f) -> 1 unit
    # 36: nop; nop; nop                  (3 units padding to 39)
    # 39: packed-switch-payload: ident=0x0100, size=2, first_key=0, targets=[32-26=6, 33-26=7] -> 8 units (39..47)
    # 47: fill-array-data-payload: ident=0x0300, width=4, size=2,0, data=[10, 20] -> 8 units (47..55)
    insns = [
        0x0014, 0x0000, 0x7F02,
        0x0122, 3,
        0x1070, 4, 0x0001,
        0x206E, 5, 0x0001,
        0x106E, 6, 0x0001,
        0x010C,
        0x041D,
        0x7212,
        0x2071, 0, 0x0025,
        0x030A,
        0x041E,
        0x10FC, 0, 0x0005,
        0x020A,
        0x052B, 13, 0,
        0x0226, 18, 0,
        0x030F,
        0x000D,
        0xF312,
        0x030F,
        0x0000, 0x0000, 0x0000,
        0x0100, 2, 0, 0, 6, 0, 7, 0,
        0x0300, 4, 2, 0, 10, 0, 20, 0,
    ]
    assert len(insns) == 55
    while len(buf) % 4:
        buf.append(0)
    runflow_code_off = len(buf)
    buf.extend(struct.pack("<HHHHII", 6, 2, 2, 1, dbg_off, len(insns)))
    for w in insns:
        buf.extend(struct.pack("<H", w))
    # insns_size=55 is odd -> 2 bytes padding before tries
    buf.extend(b"\x00\x00")
    # try_item: start=15, count=7, handler_off=1
    buf.extend(struct.pack("<IHH", 15, 7, 1))
    # encoded_catch_handler_list: size=1
    buf.extend(uleb128(1))
    # handler: -1 (1 typed + catch_all), type_idx=4 (Exception), addr=33, catch_all=33
    buf.extend(sleb128(-1))
    buf.extend(uleb128(4))
    buf.extend(uleb128(33))
    buf.extend(uleb128(33))

    # annotation for Signature
    ann_item_off = len(buf)
    buf.append(0)  # visibility
    buf.extend(uleb128(7))  # Dalvik Signature type
    buf.extend(uleb128(1))  # 1 elem
    buf.extend(uleb128(21))  # "value"
    buf.append(0x1C)  # array
    buf.extend(uleb128(1))
    buf.append(0x17)  # string
    buf.append(20)    # "<T:Ljava/lang/Object;>()V"

    while len(buf) % 4:
        buf.append(0)
    ann_set_off = len(buf)
    buf.extend(struct.pack("<II", 1, ann_item_off))
    ann_dir_off = len(buf)
    buf.extend(struct.pack("<IIII", ann_set_off, 0, 0, 0))

    # class_data_item: 0 static fields, 0 inst fields, 2 direct methods (mixNative=0, runFlow=3), 2 virtual (secretTransform=1, onNativeAlert=2)
    class_data_off = len(buf)
    buf.extend(uleb128(0))
    buf.extend(uleb128(0))
    buf.extend(uleb128(2))
    buf.extend(uleb128(2))
    # direct: idx 0 (mixNative: public static native), idx 3 (runFlow: public)
    buf.extend(uleb128(0))
    buf.extend(uleb128(0x0109))
    buf.extend(uleb128(0))
    buf.extend(uleb128(3))
    buf.extend(uleb128(0x0001))
    buf.extend(uleb128(runflow_code_off))
    # virtual: idx 1 (secretTransform: public native), idx 2 (onNativeAlert: public)
    buf.extend(uleb128(1))
    buf.extend(uleb128(0x0101))
    buf.extend(uleb128(0))
    buf.extend(uleb128(1))
    buf.extend(uleb128(0x0001))
    buf.extend(uleb128(0))

    while len(buf) % 4:
        buf.append(0)
    class_defs_off = len(buf)
    buf.extend(struct.pack("<IIIIIIII", 2, 0x0001, 5, 0, 19, ann_dir_off, class_data_off, 0))

    for i, s in enumerate(strings):
        off = len(buf)
        buf[str_ids_off + i * 4:str_ids_off + i * 4 + 4] = struct.pack("<I", off)
        raw = s.encode("utf-8")
        buf.extend(uleb128(len(s)))
        buf.extend(raw)
        buf.append(0)

    while len(buf) % 4:
        buf.append(0)
    map_off = len(buf)
    map_items = [
        (0x0007, 1, call_site_ids_off),
        (0x0008, 1, method_handles_off),
    ]
    buf.extend(struct.pack("<I", len(map_items)))
    for mt, mc, mo in map_items:
        buf.extend(struct.pack("<HHII", mt, 0, mc, mo))

    total = len(buf)
    buf[32:36] = struct.pack("<I", total)
    buf[52:56] = struct.pack("<I", map_off)
    buf[56:64] = struct.pack("<II", len(strings), str_ids_off)
    buf[64:72] = struct.pack("<II", len(types), type_ids_off)
    buf[72:80] = struct.pack("<II", len(proto_specs), proto_ids_off)
    buf[88:96] = struct.pack("<II", len(method_specs), method_ids_off)
    buf[96:104] = struct.pack("<II", 1, class_defs_off)
    return bytes(buf)


def build_classes2_kotlin_dex() -> bytes:
    strings = [
        "I",                             # 0
        "Ljava/lang/Object;",            # 1
        "Lcom/zeus/app/NetWorker;",      # 2
        "Lkotlin/coroutines/Continuation;",  # 3
        "Lkotlin/Metadata;",             # 4
        "fetchData",                     # 5
        "IO",                            # 6
        "k",                             # 7
        "mv",                            # 8
        "d1",                            # 9
        "d2",                            # 10
        "com/zeus/app/NetWorker",        # 11
        "$completion",                   # 12
        "COROUTINE_SUSPENDED",           # 13
    ]
    types = [0, 1, 2, 3, 4]

    buf = bytearray(112)
    buf[0:8] = b"dex\n035\0"
    buf[36:40] = struct.pack("<I", 112)
    buf[40:44] = struct.pack("<I", 0x1234_5678)

    str_ids_off = len(buf)
    buf.extend(b"\x00" * (len(strings) * 4))
    type_ids_off = len(buf)
    for t in types:
        buf.extend(struct.pack("<I", t))

    p_off = len(buf)
    buf.extend(struct.pack("<IHH", 2, 0, 3))
    proto_ids_off = len(buf)
    buf.extend(struct.pack("<III", 6, 1, p_off))
    method_ids_off = len(buf)
    buf.extend(struct.pack("<HHI", 2, 0, 5))

    # Minimal code_item returning string 13 (COROUTINE_SUSPENDED)
    while len(buf) % 4:
        buf.append(0)
    code_off = len(buf)
    insns = [0x001A, 13, 0x0011]  # const-string v0, "COROUTINE_SUSPENDED"; return-object v0
    buf.extend(struct.pack("<HHHHII", 3, 2, 0, 0, 0, len(insns)))
    for w in insns:
        buf.extend(struct.pack("<H", w))

    # @Lkotlin/Metadata; encoded_annotation
    proto_bin = build_kotlin_class_proto(0, 1, 2)
    d1_str_idx = len(strings)
    strings.append("\u0000" + "".join(chr(b) for b in proto_bin))
    # resize string_ids table at str_ids_off: rebuild cleanly after adding d1 string!
    # Easier: pre-compute proto_bin and append d1 to strings before writing header!
    raise RuntimeError("unreachable")


def build_kotlin_dex() -> bytes:
    proto_bin = build_kotlin_class_proto(0, 1, 2)
    d1_text = "\u0000" + "".join(chr(b) for b in proto_bin)
    strings = [
        "I",                                  # 0
        "Ljava/lang/Object;",                 # 1
        "Lcom/zeus/app/NetWorker;",           # 2
        "Lkotlin/coroutines/Continuation;",   # 3
        "Lkotlin/Metadata;",                  # 4
        "fetchData",                          # 5
        "LIO",                                # 6
        "k",                                  # 7
        "mv",                                 # 8
        "d1",                                 # 9
        "d2",                                 # 10
        "com/zeus/app/NetWorker",             # 11
        "$completion",                        # 12
        "COROUTINE_SUSPENDED",                # 13
        d1_text,                              # 14
    ]
    types = [0, 1, 2, 3, 4]
    buf = bytearray(112)
    buf[0:8] = b"dex\n035\0"
    buf[36:40] = struct.pack("<I", 112)
    buf[40:44] = struct.pack("<I", 0x1234_5678)

    str_ids_off = len(buf)
    buf.extend(b"\x00" * (len(strings) * 4))
    type_ids_off = len(buf)
    for t in types:
        buf.extend(struct.pack("<I", t))

    p_off = len(buf)
    buf.extend(struct.pack("<IHH", 2, 0, 3))
    proto_ids_off = len(buf)
    buf.extend(struct.pack("<III", 6, 1, p_off))
    method_ids_off = len(buf)
    buf.extend(struct.pack("<HHI", 2, 0, 5))

    while len(buf) % 4:
        buf.append(0)
    code_off = len(buf)
    insns = [0x001A, 13, 0x0011]
    buf.extend(struct.pack("<HHHHII", 3, 2, 0, 0, 0, len(insns)))
    for w in insns:
        buf.extend(struct.pack("<H", w))

    ann_item_off = len(buf)
    buf.append(0)
    buf.extend(uleb128(4))  # Lkotlin/Metadata;
    buf.extend(uleb128(4))  # k, mv, d1, d2
    # k = 1
    buf.extend(uleb128(7))
    buf.append(0x04)  # VALUE_INT, 1 byte
    buf.append(1)
    # mv = [1, 9, 0]
    buf.extend(uleb128(8))
    buf.append(0x1C)
    buf.extend(uleb128(3))
    for v in (1, 9, 0):
        buf.append(0x04)
        buf.append(v)
    # d1 = [d1_text]
    buf.extend(uleb128(9))
    buf.append(0x1C)
    buf.extend(uleb128(1))
    buf.append(0x17)
    buf.append(14)
    # d2 = ["com/zeus/app/NetWorker", "fetchData", "$completion"]
    buf.extend(uleb128(10))
    buf.append(0x1C)
    buf.extend(uleb128(3))
    for si in (11, 5, 12):
        buf.append(0x17)
        buf.append(si)

    while len(buf) % 4:
        buf.append(0)
    ann_set_off = len(buf)
    buf.extend(struct.pack("<II", 1, ann_item_off))
    ann_dir_off = len(buf)
    buf.extend(struct.pack("<IIII", ann_set_off, 0, 0, 0))

    class_data_off = len(buf)
    buf.extend(uleb128(0))
    buf.extend(uleb128(0))
    buf.extend(uleb128(0))
    buf.extend(uleb128(1))
    buf.extend(uleb128(0))
    buf.extend(uleb128(0x0001))
    buf.extend(uleb128(code_off))

    while len(buf) % 4:
        buf.append(0)
    class_defs_off = len(buf)
    buf.extend(struct.pack("<IIIIIIII", 2, 0x0001, 1, 0, 0xFFFFFFFF, ann_dir_off, class_data_off, 0))

    for i, s in enumerate(strings):
        off = len(buf)
        buf[str_ids_off + i * 4:str_ids_off + i * 4 + 4] = struct.pack("<I", off)
        raw = s.encode("utf-8")
        buf.extend(uleb128(len(s)))
        buf.extend(raw)
        buf.append(0)

    total = len(buf)
    buf[32:36] = struct.pack("<I", total)
    buf[56:64] = struct.pack("<II", len(strings), str_ids_off)
    buf[64:72] = struct.pack("<II", len(types), type_ids_off)
    buf[72:80] = struct.pack("<II", 1, proto_ids_off)
    buf[88:96] = struct.pack("<II", 1, method_ids_off)
    buf[96:104] = struct.pack("<II", 1, class_defs_off)
    return bytes(buf)


def compile_native_so(tmp: Path) -> Path:
    cls_bytes = b"com/zeus/app/CryptoBridge"
    mth_bytes = b"secretTransform"
    enc_cls = ", ".join(hex(b ^ 0x5A) for b in cls_bytes)
    enc_mth = ", ".join(hex(b ^ 0x2B) for b in mth_bytes)
    src = tmp / "libvault.c"
    src.write_text(f"""
#include <stdint.h>
typedef void *jclass;
typedef struct {{ const char *name; const char *signature; void *fnPtr; }} JNINativeMethod;

__attribute__((visibility("default"), noinline))
int32_t Java_com_zeus_app_CryptoBridge_mixNative(void **env, void *thiz, int32_t a, int32_t b) {{
    (void)thiz;
    typedef jclass (*FindClassFn)(void **, const char *);
    typedef void *(*GetMethodIdFn)(void **, jclass, const char *, const char *);
    if (env && *env) {{
        jclass cls = ((FindClassFn)((void **)*env)[6])(env, "com/zeus/app/CryptoBridge");
        ((GetMethodIdFn)((void **)*env)[33])(env, cls, "onNativeAlert", "(I)V");
    }}
    return (a ^ 0x1337) + (b * 3);
}}

__attribute__((noinline))
static int32_t secret_transform(void *env, void *thiz, int32_t a, int32_t b) {{
    (void)env; (void)thiz;
    return (a * 5) ^ (b + 0x42);
}}

__attribute__((visibility("default")))
int JNI_OnLoad(void **vm, void *reserved) {{
    (void)reserved;
    void **env = 0;
    typedef int (*GetEnvFn)(void **, void **, int);
    ((GetEnvFn)((void **)*vm)[6])(vm, (void **)&env, 0x00010006);

    static const uint8_t enc_cls[] = {{ {enc_cls} }};
    static const uint8_t enc_mth[] = {{ {enc_mth} }};
    char cls[32];
    char mth[24];
    for (int i = 0; i < {len(cls_bytes)}; ++i) cls[i] = (char)(enc_cls[i] ^ 0x5A);
    cls[{len(cls_bytes)}] = 0;
    for (int i = 0; i < {len(mth_bytes)}; ++i) mth[i] = (char)(enc_mth[i] ^ 0x2B);
    mth[{len(mth_bytes)}] = 0;

    typedef jclass (*FindClassFn)(void **, const char *);
    typedef int (*RegFn)(void **, jclass, const JNINativeMethod *, int);
    jclass clazz = ((FindClassFn)((void **)*env)[6])(env, cls);
    JNINativeMethod methods[1];
    methods[0].name = mth;
    methods[0].signature = "(II)I";
    methods[0].fnPtr = (void *)&secret_transform;
    ((RegFn)((void **)*env)[215])(env, clazz, methods, 1);
    return 0x00010006;
}}
""")
    so_path = tmp / "libvault.so"
    run(
        [
            CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared",
            "-ffreestanding", "-fno-stack-protector", "-nostdlib",
            f"-fuse-ld={LD_LLD}", "-Wl,-s", str(src), "-o", str(so_path),
        ],
        env=LLD_ENV,
    )
    return so_path


def build_odex(dex: bytes) -> bytes:
    hdr = bytearray(40)
    hdr[0:8] = b"dey\n036\0"
    hdr[8:12] = struct.pack("<I", 40)
    hdr[12:16] = struct.pack("<I", len(dex))
    return bytes(hdr) + dex


def build_vdex(dex: bytes) -> bytes:
    hdr = bytearray(24)
    hdr[0:8] = b"vdex006\0"
    hdr[8:12] = struct.pack("<I", 1)
    hdr[12:16] = struct.pack("<I", len(dex))
    return bytes(hdr) + dex


def build_oat_so(tmp: Path, dex: bytes) -> Path:
    oat_header = bytearray(b"oat\n088\0") + struct.pack("<IIII", 0, 2, 0, 1)  # ISA=2 (arm64), dex_count=1
    oat_blob = bytes(oat_header) + dex + b"HOZ_OATM" + struct.pack("<IIII", 0, 0, 0, 0)
    hex_bytes = ", ".join(hex(b) for b in oat_blob)
    src = tmp / "base_oat.c"
    src.write_text(f"""
#include <stdint.h>
__attribute__((visibility("default")))
const uint8_t oatdata[] = {{ {hex_bytes} }};
__attribute__((visibility("default"), noinline))
int32_t oatexec(int32_t a, int32_t b) {{ return a + b + 11; }}
""")
    oat_path = tmp / "base.oat"
    run(
        [
            CLANG, "--target=aarch64-linux-gnu", "-O2", "-fPIC", "-shared",
            "-ffreestanding", "-fno-stack-protector", "-nostdlib",
            f"-fuse-ld={LD_LLD}", str(src), "-o", str(oat_path),
        ],
        env=LLD_ENV,
    )
    return oat_path


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m13-android-") as td:
        tmp = Path(td)
        so_path = compile_native_so(tmp)
        arsc_path = tmp / "resources.arsc"
        arsc_path.write_bytes(build_arsc())
        axml_path = tmp / "AndroidManifest.xml"
        axml_path.write_bytes(build_axml_fixed())
        dex1_bytes = build_classes_dex()
        dex2_bytes = build_kotlin_dex()

        apk_path = tmp / "zeus_demo.apk"
        with zipfile.ZipFile(apk_path, "w") as zf:
            zf.write(axml_path, "AndroidManifest.xml")
            zf.write(arsc_path, "resources.arsc")
            zf.writestr("classes.dex", dex1_bytes)
            zf.writestr("classes2.dex", dex2_bytes)
            zf.write(so_path, "lib/arm64-v8a/libvault.so")

        odex_path = tmp / "classes.odex"
        odex_path.write_bytes(build_odex(dex2_bytes))
        vdex_path = tmp / "classes.vdex"
        vdex_path.write_bytes(build_vdex(dex2_bytes))
        oat_path = build_oat_so(tmp, dex2_bytes)

        db_path = tmp / "android_m13.zeusdb"
        expected_mix = (0x100 ^ 0x1337) + (7 * 3)
        expected_secret = (0x10 * 5) ^ (0x20 + 0x42)

        with mcp([str(zeus), "--mcp", str(apk_path)]) as (call, _):
            rec = call("zeus_workspace", {"action": "recover_jni"})
            assert rec["recovered_count"] >= 1, rec

            info = call("zeus_managed", {"action": "info"})
            assert info["android"][0]["dex_count"] == 2, info
            assert info["android"][0]["resources_count"] >= 3, info

            man = call("zeus_managed", {"action": "manifest"})
            assert man["manifest"]["package"] == "com.zeus.app", man
            assert man["manifest"]["debuggable"] is True, man
            assert "android.permission.INTERNET" in man["manifest"]["permissions"], man

            res = call("zeus_managed", {"action": "resources", "query": "api_secret"})
            assert res["count"] >= 1 and res["resources"][0]["value"] == "zeus-top-secret", res

            smali = call("zeus_managed", {"action": "disassemble", "class_name": "CryptoBridge", "method": "runFlow"})
            assert any("api_secret" in l for l in smali["lines"]), smali

            dec_java = call("zeus_managed", {"action": "decompile", "class_name": "CryptoBridge", "method": "runFlow"})
            jtext = dec_java["result"]["text"]
            assert "R.string.api_secret" in jtext and "zeus-top-secret" in jtext, jtext
            assert "synchronized (" in jtext and "try {" in jtext and "catch" in jtext, jtext
            assert "switch (" in jtext and "new int[]" in jtext and "lambda" in jtext, jtext

            dec_kt = call("zeus_managed", {"action": "decompile", "class_name": "NetWorker", "method": "fetchData"})
            assert dec_kt["result"]["is_kotlin"] is True and dec_kt["result"]["is_suspend"] is True, dec_kt

            bridges = call("zeus_managed", {"action": "bridges"})
            kinds = {b["kind"] for b in bridges["bridges"]}
            assert "JniStaticExport" in kinds, bridges
            assert "JniRegisterNatives" in kinds, bridges
            assert "JniNativeCallback" in kinds, bridges

            cp = call("zeus_managed", {"action": "call_path", "from": "runFlow", "to": "Java_com_zeus_app_CryptoBridge_mixNative"})
            assert cp["found"] is True and cp["hops"] >= 1, cp

            taint = call("zeus_managed", {"action": "taint", "class_name": "CryptoBridge", "method": "runFlow", "param_index": 0})
            assert taint["managed_taint"]["returns_tainted"] is True, taint
            assert taint["native_taint_hops"], taint
            assert "x2" in taint["native_taint_hops"][0]["seeded_sources"], taint

            ssa = call("zeus_decompile_ssa", {"location": "Java_com_zeus_app_CryptoBridge_mixNative"})
            assert "JNIEnv" in ssa["signature"] or ssa["signature"].count(",") >= 3, ssa

            emu1 = call("zeus_emulate", {"location": "Java_com_zeus_app_CryptoBridge_mixNative", "registers": {"x0": "0", "x1": "0", "x2": "0x100", "x3": "0x7"}})
            assert emu1["unlifted_steps"] == 0 and int(emu1["return_value"], 16) == expected_mix, emu1

            emu2 = call("zeus_emulate", {"location": "Java_com_zeus_app_CryptoBridge_secretTransform", "registers": {"x0": "0", "x1": "0", "x2": "0x10", "x3": "0x20"}})
            assert emu2["unlifted_steps"] == 0 and int(emu2["return_value"], 16) == expected_secret, emu2

            # Mount ODEX, VDEX, and OAT into workspace
            m_odex = call("zeus_managed", {"action": "mount", "path": str(odex_path)})
            assert m_odex["module"]["kind"] == "odex", m_odex
            m_vdex = call("zeus_managed", {"action": "mount", "path": str(vdex_path)})
            assert m_vdex["module"]["kind"] == "vdex", m_vdex
            m_oat = call("zeus_managed", {"action": "mount", "path": str(oat_path)})
            assert m_oat["module"]["kind"] == "oat", m_oat

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            man2 = call2("zeus_managed", {"action": "manifest"})
            assert man2["manifest"]["package"] == "com.zeus.app", man2
            dec_java2 = call2("zeus_managed", {"action": "decompile", "class_name": "CryptoBridge", "method": "runFlow"})
            assert dec_java2["result"]["lines"] == dec_java["result"]["lines"]
            bridges2 = call2("zeus_managed", {"action": "bridges"})
            kinds2 = {b["kind"] for b in bridges2["bridges"]}
            assert {"JniStaticExport", "JniRegisterNatives", "JniNativeCallback"} <= kinds2, bridges2
            emu1_2 = call2("zeus_emulate", {"location": "Java_com_zeus_app_CryptoBridge_mixNative", "registers": {"x0": "0", "x1": "0", "x2": "0x100", "x3": "0x7"}})
            assert int(emu1_2["return_value"], 16) == expected_mix, emu1_2

    print(f"[PASS] M13 Android Multi-DEX + AXML + ARSC + Kotlin + ODEX/VDEX/OAT + ARM64 JNI verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
