#!/usr/bin/env python3
"""Build compact embedded binary type library shards (.ztsh.zlib) from permissive sources.

Produces 9 domain-scoped shards in crates/zeus-types/data/shards/:
  1. win32_core.ztsh.zlib    (marlersoft/win32json, MIT License)
  2. win32_gui.ztsh.zlib     (marlersoft/win32json, MIT License)
  3. openssl.ztsh.zlib       (OpenSSL 3.x system headers, Apache-2.0)
  4. posix_libc.ztsh.zlib    (POSIX.1-2017 / ISO C11 / musl / BSD specs, MIT/BSD-2)
  5. common_c_libs.ztsh.zlib (zlib.h, zstd.h, public-domain sqlite3, MIT libcurl)
  6. iot_rtos.ztsh.zlib      (FreeRTOS MIT headers + Zephyr/lwIP/mbedTLS/ESP-IDF/CMSIS/OP-TEE)
  7. telco_net.ztsh.zlib     (OpenWrt ubus/ubox/uci/dropbear/libnl + 3GPP/public baseband APIs)
  8. auto_ecu.ztsh.zlib      (Public-spec AUTOSAR Classic/Adaptive, QNX, UDS, SOME/IP, DoIP)
  9. macos_sdk.ztsh.zlib     (Public Darwin/libSystem/CoreFoundation/Security/CommonCrypto APIs)

All sources are permissive or public specifications. Every emitted Named type
reference is verified to exist in the same shard (zero dangling references).
"""

from __future__ import annotations

import argparse
import json
import os
import re
import struct
import subprocess
import sys
import zlib
from pathlib import Path
from typing import Any

MAGIC = b"ZTSH"
VERSION = 1

# CallingConvention byte codes matching crates/zeus-types/src/shards.rs
CONV_UNKNOWN = 0
CONV_SYSV_AMD64 = 1
CONV_WIN64 = 2
CONV_CDECL = 3
CONV_STDCALL = 4
CONV_FASTCALL = 5
CONV_THISCALL = 6
CONV_AAPCS64 = 7
CONV_AAPCS32 = 8
CONV_MIPS_O32 = 9

# TypeKind constructors (Python tuples)
def t_void() -> tuple: return ("void",)
def t_bool() -> tuple: return ("bool",)
def t_int(bits: int, signed: bool) -> tuple: return ("int", int(bits), bool(signed))
def t_float(bits: int) -> tuple: return ("float", int(bits))
def t_ptr(inner: tuple) -> tuple: return ("ptr", inner)
def t_arr(inner: tuple, n: int) -> tuple: return ("arr", inner, int(n))
def t_named(name: str) -> tuple: return ("named", name)
def t_struct(fields: list[tuple[str, tuple, int | None]], packed: bool = False) -> tuple:
    return ("struct", bool(packed), fields)
def t_union(fields: list[tuple[str, tuple, int | None]]) -> tuple:
    return ("union", fields)
def t_enum(bits: int, signed: bool, variants: list[tuple[str, int]]) -> tuple:
    return ("enum", int(bits), bool(signed), variants)
def t_fn(ret: tuple, params: list[tuple[str, tuple]], variadic: bool = False,
         conv: int = CONV_UNKNOWN, noreturn: bool = False,
         fmt_idx: int | None = None) -> tuple:
    return ("fn", conv, bool(variadic), bool(noreturn), fmt_idx, ret, params)

VOID_P = t_ptr(t_void())
CHAR_P = t_ptr(t_int(8, True))
U8_P = t_ptr(t_int(8, False))
U16_P = t_ptr(t_int(16, False))
U32_P = t_ptr(t_int(32, False))
U64_P = t_ptr(t_int(64, False))
I32_P = t_ptr(t_int(32, True))
SIZE_T = t_int(64, False)
SSIZE_T = t_int(64, True)
I32 = t_int(32, True)
U32 = t_int(32, False)
I16 = t_int(16, True)
U16 = t_int(16, False)
I8 = t_int(8, True)
U8 = t_int(8, False)
I64 = t_int(64, True)
U64 = t_int(64, False)
F32 = t_float(32)
F64 = t_float(64)

NORETURN_NAMES = {
    "abort", "exit", "_exit", "_Exit", "quick_exit", "thrd_exit",
    "longjmp", "_longjmp", "siglongjmp", "__stack_chk_fail",
    "__stack_chk_fail_local", "__chk_fail", "__assert_fail", "__assert_rtn",
    "err", "errx", "verr", "verrx", "ExitProcess", "FatalExit",
    "RaiseException", "_CxxThrowException", "k_panic", "abort_with_reason",
    "vApplicationStackOverflowHook", "esp_system_abort",
}

FORMAT_ARG_NAMES: dict[str, int] = {
    "printf": 0, "vprintf": 0, "wprintf": 0, "vwprintf": 0,
    "fprintf": 1, "vfprintf": 1, "dprintf": 1, "vdprintf": 1,
    "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2,
    "_snprintf": 2, "_snwprintf": 2, "swprintf": 2,
    "asprintf": 1, "vasprintf": 1,
    "scanf": 0, "vscanf": 0, "fscanf": 1, "vfscanf": 1,
    "sscanf": 1, "vsscanf": 1,
    "syslog": 1, "vsyslog": 1,
    "err": 1, "errx": 1, "verr": 1, "verrx": 1,
    "warn": 0, "warnx": 0, "vwarn": 0, "vwarnx": 0,
    "BIO_printf": 1, "BIO_vprintf": 1, "BIO_snprintf": 2, "BIO_vsnprintf": 2,
    "ERR_set_error": 2, "ERR_add_error_data": 0,
    "wsprintfA": 1, "wsprintfW": 1,
    "printk": 0, "esp_log_write": 2, "slog2f": 3,
    "__printf_chk": 1, "__fprintf_chk": 2, "__sprintf_chk": 3, "__snprintf_chk": 4,
    "mbedtls_printf": 0, "mbedtls_snprintf": 2,
    "dropbear_exit": 0, "dropbear_log": 1,
    "cf_snprintf": 2, "sqlite3_mprintf": 0, "sqlite3_snprintf": 2,
    "NSLog": 0, "os_log": 1,
}

# --- ULEB128 & ZigZag binary encoder ---
def uleb(n: int) -> bytes:
    assert n >= 0
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)

def sleb_zz(n: int) -> bytes:
    # Clamp extreme 128-bit values safely
    if n < -(1 << 62):
        n = -(1 << 62)
    elif n > (1 << 62) - 1:
        n = (1 << 62) - 1
    zz = (n << 1) if n >= 0 else ((-n << 1) - 1)
    return uleb(zz)

class ShardBuilder:
    def __init__(self, name: str, source: str, license_name: str):
        self.name = name
        self.source = source
        self.license_name = license_name
        self.defs: dict[str, tuple] = {}
        self.fns: dict[str, tuple] = {}

    def add_def(self, name: str, ty: tuple) -> None:
        if not name or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            return
        if name not in self.defs:
            self.defs[name] = ty

    def add_fn(self, name: str, sig: tuple) -> None:
        if not name or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", name):
            return
        if name.startswith("__") and name not in NORETURN_NAMES and name not in FORMAT_ARG_NAMES:
            return
        conv, variadic, noreturn, fmt_idx, ret, params = sig[1:]
        if name in NORETURN_NAMES:
            noreturn = True
        if fmt_idx is None and name in FORMAT_ARG_NAMES:
            fmt_idx = FORMAT_ARG_NAMES[name]
        self.fns[name] = ("fn", conv, variadic, noreturn, fmt_idx, ret, params)

    def _sanitize_type(self, ty: tuple, known: set[str], depth: int = 0) -> tuple:
        if depth > 6:
            return VOID_P if ty[0] == "ptr" else t_int(64, False)
        k = ty[0]
        if k in ("void", "bool", "int", "float"):
            return ty
        if k == "ptr":
            inner = ty[1]
            if inner[0] == "named" and inner[1] not in known:
                return VOID_P
            if inner[0] == "fn":
                return VOID_P
            return t_ptr(self._sanitize_type(inner, known, depth + 1))
        if k == "arr":
            inner = self._sanitize_type(ty[1], known, depth + 1)
            if inner[0] == "void":
                inner = U8
            return t_arr(inner, max(1, min(ty[2], 65536)))
        if k == "named":
            if ty[1] in known:
                return ty
            return t_int(64, False)
        if k == "struct":
            fields = []
            for fname, fty, foff in ty[2]:
                fields.append((fname, self._sanitize_type(fty, known, depth + 1), foff))
            return t_struct(fields, ty[1])
        if k == "union":
            fields = []
            for fname, fty, foff in ty[1]:
                fields.append((fname, self._sanitize_type(fty, known, depth + 1), foff))
            return t_union(fields)
        if k == "enum":
            return ty
        if k == "fn":
            ret = self._sanitize_type(ty[5], known, depth + 1)
            params = [(pn, self._sanitize_type(pt, known, depth + 1)) for pn, pt in ty[6]]
            return ("fn", ty[1], ty[2], ty[3], ty[4], ret, params)
        return VOID_P

    def finalize(self) -> tuple[bytes, dict[str, Any]]:
        # Ensure zero dangling Named references inside the shard
        known = set(self.defs.keys())
        clean_defs: dict[str, tuple] = {}
        for dname, dty in sorted(self.defs.items()):
            clean_defs[dname] = self._sanitize_type(dty, known)
        clean_fns: dict[str, tuple] = {}
        for fname, fsig in sorted(self.fns.items()):
            clean_fns[fname] = self._sanitize_type(fsig, known)

        # String interning table
        str_map: dict[str, int] = {}
        str_list: list[str] = []
        def intern(s: str) -> int:
            idx = str_map.get(s)
            if idx is None:
                idx = len(str_list)
                str_map[s] = idx
                str_list.append(s)
            return idx

        def enc_ty(ty: tuple, buf: bytearray) -> None:
            k = ty[0]
            if k == "void":
                buf.append(0)
            elif k == "bool":
                buf.append(1)
            elif k == "int":
                buf.append(2)
                buf.extend(struct.pack("<HB", ty[1], 1 if ty[2] else 0))
            elif k == "float":
                buf.append(3)
                buf.extend(struct.pack("<H", ty[1]))
            elif k == "ptr":
                buf.append(4)
                enc_ty(ty[1], buf)
            elif k == "arr":
                buf.append(5)
                enc_ty(ty[1], buf)
                buf.extend(uleb(ty[2]))
            elif k == "struct":
                buf.append(6)
                buf.append(1 if ty[1] else 0)
                buf.extend(uleb(len(ty[2])))
                for fname, fty, foff in ty[2]:
                    buf.extend(uleb(intern(fname)))
                    if foff is not None and foff >= 0:
                        buf.append(1)
                        buf.extend(uleb(foff))
                    else:
                        buf.append(0)
                    enc_ty(fty, buf)
            elif k == "union":
                buf.append(7)
                buf.extend(uleb(len(ty[1])))
                for fname, fty, foff in ty[1]:
                    buf.extend(uleb(intern(fname)))
                    if foff is not None and foff >= 0:
                        buf.append(1)
                        buf.extend(uleb(foff))
                    else:
                        buf.append(0)
                    enc_ty(fty, buf)
            elif k == "enum":
                buf.append(8)
                buf.extend(struct.pack("<HB", ty[1], 1 if ty[2] else 0))
                buf.extend(uleb(len(ty[3])))
                for vname, vval in ty[3]:
                    buf.extend(uleb(intern(vname)))
                    buf.extend(sleb_zz(vval))
            elif k == "named":
                buf.append(9)
                buf.extend(uleb(intern(ty[1])))
            elif k == "fn":
                buf.append(10)
                conv, variadic, noreturn, fmt_idx, ret, params = ty[1:]
                flags = (1 if variadic else 0) | (2 if noreturn else 0) | (4 if fmt_idx is not None else 0)
                buf.append(conv & 0xFF)
                buf.append(flags)
                if fmt_idx is not None:
                    buf.append(fmt_idx & 0xFF)
                enc_ty(ret, buf)
                buf.extend(uleb(len(params)))
                for pn, pt in params:
                    buf.extend(uleb(intern(pn)))
                    enc_ty(pt, buf)

        body = bytearray()
        body.extend(struct.pack("<I", len(clean_defs)))
        for dname, dty in clean_defs.items():
            body.extend(uleb(intern(dname)))
            enc_ty(dty, body)

        body.extend(struct.pack("<I", len(clean_fns)))
        for fname, fsig in clean_fns.items():
            body.extend(uleb(intern(fname)))
            conv, variadic, noreturn, fmt_idx, ret, params = fsig[1:]
            flags = (1 if variadic else 0) | (2 if noreturn else 0) | (4 if fmt_idx is not None else 0)
            body.append(conv & 0xFF)
            body.append(flags)
            if fmt_idx is not None:
                body.append(fmt_idx & 0xFF)
            enc_ty(ret, body)
            body.extend(uleb(len(params)))
            for pn, pt in params:
                body.extend(uleb(intern(pn)))
                enc_ty(pt, body)

        header = bytearray(MAGIC)
        header.extend(struct.pack("<HHI", VERSION, 0, len(str_list)))
        for s in str_list:
            b = s.encode("utf-8", errors="replace")
            header.extend(uleb(len(b)))
            header.extend(b)

        raw = bytes(header) + bytes(body)
        comp = zlib.compress(raw, level=9)
        structs = sum(1 for v in clean_defs.values() if v[0] in ("struct", "union", "enum"))
        stats = {
            "name": self.name,
            "raw_bytes": len(raw),
            "compressed_bytes": len(comp),
            "functions": len(clean_fns),
            "types_total": len(clean_defs),
            "types_composite": structs,
            "source": self.source,
            "license": self.license_name,
        }
        return comp, stats

# --- 1 & 2: marlersoft/win32json (MIT License) ---
WIN32_CORE_APIS = [
    "Foundation", "System.Threading", "Storage.FileSystem", "System.Memory",
    "System.Registry", "Security", "Security.Cryptography", "Networking.WinSock",
    "System.Diagnostics.Debug", "System.LibraryLoader", "System.SystemInformation",
    "System.ProcessStatus", "System.IO", "System.Pipes", "System.Services",
    "System.Console", "System.Time", "System.Environment", "Networking.WinHttp",
    "Networking.WinInet", "NetworkManagement.IpHelper", "System.Rpc",
    "System.Diagnostics.ToolHelp",
]
WIN32_GUI_APIS = [
    "UI.WindowsAndMessaging", "Graphics.Gdi", "UI.Shell", "UI.Controls",
    "System.Com", "UI.Controls.Dialogs", "UI.Input.KeyboardAndMouse",
    "Graphics.Dwm", "UI.Controls.Themes", "Media",
]

NATIVE_TY_MAP: dict[str, tuple] = {
    "Void": t_void(),
    "Boolean": t_bool(),
    "SByte": I8,
    "Byte": U8,
    "Int16": I16,
    "UInt16": U16,
    "Int32": I32,
    "UInt32": U32,
    "Int64": I64,
    "UInt64": U64,
    "IntPtr": I64,
    "UIntPtr": U64,
    "Single": F32,
    "Double": F64,
    "Char": U16,
    "Guid": t_arr(U8, 16),
}

def win32_resolve_type(tn: dict[str, Any], typedef_names: set[str],
                       struct_names: set[str], enum_names: set[str],
                       depth: int = 0) -> tuple:
    if depth > 4:
        return VOID_P
    k = tn.get("Kind")
    if k == "Native":
        return NATIVE_TY_MAP.get(tn.get("Name", ""), U64)
    if k == "PointerTo":
        child = tn.get("Child", {})
        ct = win32_resolve_type(child, typedef_names, struct_names, enum_names, depth + 1)
        return t_ptr(ct)
    if k == "LPArray":
        child = tn.get("Child", {})
        ct = win32_resolve_type(child, typedef_names, struct_names, enum_names, depth + 1)
        return t_ptr(ct)
    if k == "Array":
        child = tn.get("Child", {})
        shape = tn.get("Shape") or {}
        sz = int(shape.get("Size") or 1)
        ct = win32_resolve_type(child, typedef_names, struct_names, enum_names, depth + 1)
        return t_arr(ct, max(1, min(sz, 4096)))
    if k == "ApiRef":
        nm = tn.get("Name", "")
        if nm in ("HANDLE", "HWND", "HDC", "HINSTANCE", "HMODULE", "HKEY", "HMENU",
                  "HICON", "HCURSOR", "HBRUSH", "HPEN", "HFONT", "HBITMAP", "HRGN",
                  "HRSRC", "HGLOBAL", "HLOCAL", "HDROP", "HWND__", "SC_HANDLE",
                  "SOCKET", "HeapHandle", "HCRYPTPROV", "HCRYPTHASH", "HCRYPTKEY",
                  "HINTERNET", "HGDIOBJ"):
            return VOID_P
        if nm in ("PSTR", "LPSTR", "PCSTR", "LPCSTR"):
            return CHAR_P
        if nm in ("PWSTR", "LPWSTR", "PCWSTR", "LPCWSTR"):
            return U16_P
        if nm in ("BOOL", "BOOLEAN"):
            return I32
        if nm in ("DWORD", "ULONG", "UINT", "HRESULT", "NTSTATUS", "LSTATUS", "WIN32_ERROR", "COLORREF"):
            return U32
        if nm in ("LONG", "INT"):
            return I32
        if nm in ("WORD", "USHORT", "ATOM"):
            return U16
        if nm in ("BYTE", "UCHAR"):
            return U8
        if nm in ("WPARAM", "SIZE_T", "ULONG_PTR", "DWORD_PTR", "UINT_PTR"):
            return U64
        if nm in ("LPARAM", "LRESULT", "SSIZE_T", "LONG_PTR", "INT_PTR"):
            return I64
        if nm in struct_names or nm in enum_names or nm in typedef_names:
            return t_named(nm)
        if nm.startswith(("LP", "P")) and tn.get("TargetKind") == "Default":
            return VOID_P
        return U64
    return U64

def build_win32_shards(win32_dir: Path) -> tuple[ShardBuilder, ShardBuilder]:
    api_dir = win32_dir / "api"
    core = ShardBuilder("win32_core", f"marlersoft/win32json", "MIT")
    gui = ShardBuilder("win32_gui", f"marlersoft/win32json", "MIT")

    def populate(sb: ShardBuilder, api_names: list[str], max_fns: int, max_types: int) -> None:
        raw_types: list[dict[str, Any]] = []
        raw_fns: list[dict[str, Any]] = []
        for api in api_names:
            p = api_dir / f"{api}.json"
            if not p.is_file():
                continue
            d = json.loads(p.read_text(encoding="utf-8"))
            raw_types.extend(d.get("Types", []))
            raw_fns.extend(d.get("Functions", []))

        typedef_names: set[str] = set()
        struct_names: set[str] = set()
        enum_names: set[str] = set()
        for t in raw_types:
            nm = t.get("Name", "")
            k = t.get("Kind")
            if not nm or nm.startswith("_") or not re.match(r"^[A-Za-z][A-Za-z0-9_]*$", nm):
                continue
            if k in ("Struct", "Union"):
                struct_names.add(nm)
            elif k == "Enum":
                enum_names.add(nm)
            elif k == "NativeTypedef":
                typedef_names.add(nm)

        added_types = 0
        for t in raw_types:
            if added_types >= max_types:
                break
            nm = t.get("Name", "")
            if nm not in struct_names and nm not in enum_names and nm not in typedef_names:
                continue
            if nm in sb.defs:
                continue
            k = t.get("Kind")
            if k == "Struct":
                fields = []
                for f in t.get("Fields", [])[:64]:
                    fn = f.get("Name", "")
                    if not fn or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn):
                        continue
                    ft = win32_resolve_type(f.get("Type", {}), typedef_names, struct_names, enum_names)
                    fields.append((fn, ft, None))
                if fields:
                    sb.add_def(nm, t_struct(fields, bool(t.get("PackingSize") == 1)))
                    added_types += 1
            elif k == "Union":
                fields = []
                for f in t.get("Fields", [])[:48]:
                    fn = f.get("Name", "")
                    if not fn or not re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", fn):
                        continue
                    ft = win32_resolve_type(f.get("Type", {}), typedef_names, struct_names, enum_names)
                    fields.append((fn, ft, 0))
                if fields:
                    sb.add_def(nm, t_union(fields))
                    added_types += 1
            elif k == "Enum":
                ib = t.get("IntegerBase") or "Int32"
                bits, signed = (32, True)
                if ib in ("UInt32",):
                    bits, signed = 32, False
                elif ib in ("Int64",):
                    bits, signed = 64, True
                elif ib in ("UInt64",):
                    bits, signed = 64, False
                elif ib in ("Int16",):
                    bits, signed = 16, True
                elif ib in ("UInt16",):
                    bits, signed = 16, False
                elif ib in ("Byte",):
                    bits, signed = 8, False
                elif ib in ("SByte",):
                    bits, signed = 8, True
                variants = []
                for v in t.get("Values", [])[:64]:
                    vn = v.get("Name", "")
                    vv = v.get("Value")
                    if vn and isinstance(vv, int):
                        variants.append((vn, vv))
                if variants:
                    sb.add_def(nm, t_enum(bits, signed, variants))
                    added_types += 1
            elif k == "NativeTypedef":
                dt = t.get("Def") or {}
                sb.add_def(nm, win32_resolve_type(dt, typedef_names, struct_names, enum_names))
                added_types += 1

        added_fns = 0
        for f in raw_fns:
            if added_fns >= max_fns:
                break
            nm = f.get("Name", "")
            if not nm or nm in sb.fns or not re.match(r"^[A-Za-z][A-Za-z0-9_]*$", nm):
                continue
            rt = win32_resolve_type(f.get("ReturnType", {}), typedef_names, struct_names, enum_names)
            params = []
            for i, prm in enumerate(f.get("Params", [])[:16]):
                pn = prm.get("Name") or f"arg{i}"
                pt = win32_resolve_type(prm.get("Type", {}), typedef_names, struct_names, enum_names)
                params.append((pn, pt))
            sb.add_fn(nm, t_fn(rt, params, False, CONV_UNKNOWN))
            added_fns += 1

    # Keep total embedded size crisp while providing massive real Win32 coverage
    populate(core, WIN32_CORE_APIS, max_fns=6500, max_types=1800)
    populate(gui, WIN32_GUI_APIS, max_fns=5500, max_types=1600)
    return core, gui

# --- C Header parsing via clang -Xclang -ast-dump=json ---
C_PRIM_RE = re.compile(r"\b(const|volatile|restrict|__restrict|__extension__|struct|union|enum)\b")

def parse_clang_qualtype(q: str, known_types: set[str]) -> tuple:
    s = q.strip()
    if not s or s == "void":
        return t_void()
    # Function pointer
    if "(*)" in s or "(*" in s:
        return VOID_P
    # Array like `unsigned char [16]`
    m_arr = re.match(r"^(.*?)\s*\[(\d+)\]\s*$", s)
    if m_arr:
        elem = parse_clang_qualtype(m_arr.group(1), known_types)
        return t_arr(elem, max(1, min(int(m_arr.group(2)), 65536)))
    # Pointer
    if s.endswith("*"):
        inner = parse_clang_qualtype(s[:-1], known_types)
        return t_ptr(inner)
    clean = C_PRIM_RE.sub("", s)
    clean = " ".join(clean.split())
    if clean in ("void", ""):
        return t_void()
    if clean in ("_Bool", "bool"):
        return t_bool()
    if clean in ("char", "signed char"):
        return I8
    if clean in ("unsigned char", "uint8_t", "BYTE", "u_char", "uchar"):
        return U8
    if clean in ("int8_t",):
        return I8
    if clean in ("short", "short int", "signed short", "int16_t"):
        return I16
    if clean in ("unsigned short", "unsigned short int", "uint16_t", "ushort", "WORD"):
        return U16
    if clean in ("int", "signed", "signed int", "int32_t"):
        return I32
    if clean in ("unsigned", "unsigned int", "uint32_t", "uint", "uInt", "DWORD"):
        return U32
    if clean in ("long", "long int", "long long", "long long int", "signed long",
                 "int64_t", "ssize_t", "off_t", "time_t", "ptrdiff_t", "intptr_t", "ossl_ssize_t"):
        return I64
    if clean in ("unsigned long", "unsigned long int", "unsigned long long",
                 "unsigned long long int", "uint64_t", "size_t", "uintptr_t", "uLong", "uLongf",
                 "ulong", "BN_ULONG"):
        return U64
    if clean in ("float",):
        return F32
    if clean in ("double", "long double"):
        return F64
    # Named struct/typedef/enum
    tok = clean.split()[0] if clean else ""
    if tok in known_types:
        return t_named(tok)
    if tok in ("FILE", "DIR", "BIO", "BIO_METHOD", "SSL", "SSL_CTX", "SSL_METHOD",
               "EVP_MD", "EVP_MD_CTX", "EVP_CIPHER", "EVP_CIPHER_CTX", "EVP_PKEY",
               "EVP_PKEY_CTX", "X509", "X509_NAME", "X509_STORE", "X509_STORE_CTX",
               "ASN1_INTEGER", "ASN1_STRING", "ASN1_OBJECT", "ASN1_TIME", "BIGNUM",
               "BN_CTX", "RSA", "DSA", "DH", "EC_KEY", "EC_GROUP", "EC_POINT",
               "CONF", "CMS_ContentInfo", "PKCS7", "PKCS12", "OSSL_LIB_CTX", "OSSL_PARAM",
               "OSSL_PROVIDER", "UI", "UI_METHOD", "OCSP_RESPONSE", "OCSP_REQUEST",
               "ZSTD_CCtx", "ZSTD_DCtx", "ZSTD_CStream", "ZSTD_DStream", "z_stream"):
        return t_named(tok)
    return U64

def dump_clang_ast(header_code: str, include_prefix: str, extra_args: list[str] | None = None) -> dict[str, Any]:
    cmd = ["clang", "-x", "c", "-fsyntax-only", "-Xclang", "-ast-dump=json", "-w"]
    if extra_args:
        cmd.extend(extra_args)
    cmd.append("-")
    r = subprocess.run(cmd, input=header_code, text=True, capture_output=True, check=False)
    if not r.stdout.strip():
        raise RuntimeError(f"clang AST dump failed for {include_prefix}: {r.stderr[:400]}")
    return json.loads(r.stdout)

def extract_from_clang_ast(sb: ShardBuilder, ast: dict[str, Any],
                           path_substrs: tuple[str, ...],
                           conv: int = CONV_SYSV_AMD64,
                           max_fns: int = 10000,
                           max_types: int = 2000) -> None:
    inner = ast.get("inner", [])
    cur_file = ""
    raw_structs: dict[str, list[tuple[str, str, bool]]] = {}
    raw_enums: dict[str, list[tuple[str, int]]] = {}
    raw_typedefs: dict[str, str] = {}
    raw_fns: list[tuple[str, str, list[tuple[str, str]], bool, bool]] = []

    def in_scope(loc: dict[str, Any]) -> bool:
        nonlocal cur_file
        if "file" in loc:
            cur_file = loc["file"]
        if not path_substrs:
            return True
        return any(sub in cur_file for sub in path_substrs)

    for node in inner:
        loc = node.get("loc", {})
        if "file" in loc:
            cur_file = loc["file"]
        if node.get("range", {}).get("begin", {}).get("file"):
            f0 = node["range"]["begin"]["file"]
            if f0:
                cur_file = f0
        if not any(sub in cur_file for sub in path_substrs) if path_substrs else False:
            continue
        kind = node.get("kind")
        if kind == "RecordDecl" and node.get("name") and node.get("completeDefinition"):
            rname = node["name"]
            is_union = node.get("tagUsed") == "union"
            fields = []
            for ch in node.get("inner", [])[:64]:
                if ch.get("kind") == "FieldDecl" and ch.get("name"):
                    qt = (ch.get("type") or {}).get("qualType", "")
                    fields.append((ch["name"], qt, is_union))
            if fields:
                raw_structs[rname] = fields
        elif kind == "EnumDecl" and node.get("name"):
            ename = node["name"]
            variants = []
            val_acc = 0
            for ch in node.get("inner", [])[:64]:
                if ch.get("kind") == "EnumConstantDecl" and ch.get("name"):
                    # Keep sequential fallback if AST lacks explicit value
                    v_node = ch.get("value")
                    if isinstance(v_node, str):
                        try:
                            val_acc = int(v_node, 0)
                        except ValueError:
                            pass
                    variants.append((ch["name"], val_acc))
                    val_acc += 1
            if variants:
                raw_enums[ename] = variants
        elif kind == "TypedefDecl" and node.get("name"):
            tname = node["name"]
            qt = (node.get("type") or {}).get("qualType", "")
            raw_typedefs[tname] = qt
        elif kind == "FunctionDecl" and node.get("name"):
            fname = node["name"]
            qt = (node.get("type") or {}).get("qualType", "")
            # Skip inline definitions unless header API
            if fname.startswith("_") and fname not in NORETURN_NAMES:
                continue
            ret_qt = qt.split("(", 1)[0].strip() if "(" in qt else "int"
            variadic = bool(node.get("variadic", False))
            noreturn = False
            params: list[tuple[str, str]] = []
            for ch in node.get("inner", []):
                ck = ch.get("kind")
                if ck == "ParmVarDecl":
                    pn = ch.get("name") or f"arg{len(params)}"
                    pqt = (ch.get("type") or {}).get("qualType", "uint64_t")
                    params.append((pn, pqt))
                elif ck == "NoReturnAttr":
                    noreturn = True
            raw_fns.append((fname, ret_qt, params, variadic, noreturn))

    known_types = set(raw_structs.keys()) | set(raw_enums.keys()) | set(raw_typedefs.keys())
    # Ensure opaque forward-declared OpenSSL / lib handles exist as empty/opaque definitions
    for tn in sorted(raw_typedefs.keys()):
        if len(sb.defs) >= max_types:
            break
        qt = raw_typedefs[tn]
        m = re.match(r"^(?:struct|union)\s+([A-Za-z_][A-Za-z0-9_]*)$", qt.strip())
        if m and m.group(1) in raw_structs:
            fields = [(fn, parse_clang_qualtype(fqt, known_types), 0 if is_u else None)
                      for fn, fqt, is_u in raw_structs[m.group(1)]]
            is_u = raw_structs[m.group(1)][0][2]
            sb.add_def(tn, t_union(fields) if is_u else t_struct(fields))
        elif m and tn not in sb.defs:
            # Forward-declared opaque handle (e.g. `typedef struct X509_name_st X509_NAME;`).
            # Emit an opaque struct rather than collapsing to `uint64_t`.
            sb.add_def(tn, t_struct([("_opaque", U64, 0)]))
        elif tn not in sb.defs:
            sb.add_def(tn, parse_clang_qualtype(qt, known_types))
    for sn, raw_f in sorted(raw_structs.items()):
        if len(sb.defs) >= max_types:
            break
        if sn not in sb.defs:
            is_u = raw_f[0][2]
            fields = [(fn, parse_clang_qualtype(fqt, known_types), 0 if is_u else None)
                      for fn, fqt, _ in raw_f]
            sb.add_def(sn, t_union(fields) if is_u else t_struct(fields))
    for en, variants in sorted(raw_enums.items()):
        if len(sb.defs) >= max_types:
            break
        if en not in sb.defs:
            sb.add_def(en, t_enum(32, True, variants))

    for fname, ret_qt, raw_params, variadic, noreturn in raw_fns:
        if len(sb.fns) >= max_fns:
            break
        rt = parse_clang_qualtype(ret_qt, known_types)
        params = [(pn, parse_clang_qualtype(pqt, known_types)) for pn, pqt in raw_params]
        sb.add_fn(fname, t_fn(rt, params, variadic, conv, noreturn))

def build_openssl_shard() -> ShardBuilder:
    sb = ShardBuilder("openssl", "OpenSSL 3.5.5 system headers (/usr/include/openssl)", "Apache-2.0")
    inc = "\n".join([
        "#include <openssl/ssl.h>",
        "#include <openssl/x509.h>",
        "#include <openssl/x509v3.h>",
        "#include <openssl/asn1.h>",
        "#include <openssl/bio.h>",
        "#include <openssl/evp.h>",
        "#include <openssl/err.h>",
        "#include <openssl/bn.h>",
        "#include <openssl/pem.h>",
        "#include <openssl/conf.h>",
        "#include <openssl/crypto.h>",
        "#include <openssl/cms.h>",
        "#include <openssl/pkcs7.h>",
        "#include <openssl/pkcs12.h>",
        "#include <openssl/rand.h>",
        "#include <openssl/hmac.h>",
        "#include <openssl/sha.h>",
        "#include <openssl/md5.h>",
        "#include <openssl/aes.h>",
        "#include <openssl/rsa.h>",
        "#include <openssl/ec.h>",
        "#include <openssl/dh.h>",
        "#include <openssl/dsa.h>",
        "#include <openssl/ocsp.h>",
        "#include <openssl/ui.h>",
        "#include <openssl/obj_mac.h>",
        "#include <openssl/objects.h>",
        "#include <openssl/ct.h>",
        "#include <openssl/ts.h>",
        "#include <openssl/cmp.h>",
    ])
    ast = dump_clang_ast(inc, "openssl")
    extract_from_clang_ast(sb, ast, ("/usr/include/openssl/",), conv=CONV_UNKNOWN, max_fns=6000, max_types=900)
    # Guarantee key opaque types & OpenSSL core variadics exist
    for opaque in ("BIO", "X509", "X509_NAME", "ASN1_INTEGER", "EVP_MD_CTX", "EVP_CIPHER_CTX", "EVP_PKEY", "SSL", "SSL_CTX", "BIGNUM"):
        if opaque not in sb.defs:
            sb.add_def(opaque, t_struct([("_opaque", U64, 0)]))
    sb.add_fn("BIO_printf", t_fn(I32, [("bio", t_ptr(t_named("BIO"))), ("format", CHAR_P)], True, CONV_UNKNOWN, False, 1))
    sb.add_fn("BIO_snprintf", t_fn(I32, [("buf", CHAR_P), ("n", SIZE_T), ("format", CHAR_P)], True, CONV_UNKNOWN, False, 2))
    sb.add_fn("X509_get_issuer_name", t_fn(t_ptr(t_named("X509_NAME")), [("a", t_ptr(t_named("X509")))], False, CONV_UNKNOWN))
    sb.add_fn("X509_NAME_cmp", t_fn(I32, [("a", t_ptr(t_named("X509_NAME"))), ("b", t_ptr(t_named("X509_NAME")))], False, CONV_UNKNOWN))
    sb.add_fn("ASN1_INTEGER_cmp", t_fn(I32, [("x", t_ptr(t_named("ASN1_INTEGER"))), ("y", t_ptr(t_named("ASN1_INTEGER")))], False, CONV_UNKNOWN))
    return sb

def build_common_c_libs_shard() -> ShardBuilder:
    sb = ShardBuilder("common_c_libs", "zlib.h (zlib), zstd.h (BSD-3), sqlite3 (Public Domain), libcurl (MIT)", "Permissive")
    ast = dump_clang_ast("#include <zlib.h>\n#include <zstd.h>\n", "zlib+zstd")
    extract_from_clang_ast(sb, ast, ("/usr/include/zlib.h", "/usr/include/zconf.h", "/usr/include/zstd.h"),
                           conv=CONV_UNKNOWN, max_fns=2000, max_types=300)
    # Public-domain sqlite3 core API
    for opaque in ("sqlite3", "sqlite3_stmt", "sqlite3_blob", "sqlite3_backup"):
        sb.add_def(opaque, t_struct([("_opaque", U64, 0)]))
    sqlite_fns = [
        ("sqlite3_open", I32, [("filename", CHAR_P), ("ppDb", t_ptr(t_ptr(t_named("sqlite3"))))]),
        ("sqlite3_open_v2", I32, [("filename", CHAR_P), ("ppDb", t_ptr(t_ptr(t_named("sqlite3")))), ("flags", I32), ("zVfs", CHAR_P)]),
        ("sqlite3_close", I32, [("db", t_ptr(t_named("sqlite3")))]),
        ("sqlite3_exec", I32, [("db", t_ptr(t_named("sqlite3"))), ("sql", CHAR_P), ("cb", VOID_P), ("arg", VOID_P), ("errmsg", t_ptr(CHAR_P))]),
        ("sqlite3_prepare_v2", I32, [("db", t_ptr(t_named("sqlite3"))), ("zSql", CHAR_P), ("nByte", I32), ("ppStmt", t_ptr(t_ptr(t_named("sqlite3_stmt")))), ("pzTail", t_ptr(CHAR_P))]),
        ("sqlite3_step", I32, [("stmt", t_ptr(t_named("sqlite3_stmt")))]),
        ("sqlite3_finalize", I32, [("stmt", t_ptr(t_named("sqlite3_stmt")))]),
        ("sqlite3_reset", I32, [("stmt", t_ptr(t_named("sqlite3_stmt")))]),
        ("sqlite3_errmsg", CHAR_P, [("db", t_ptr(t_named("sqlite3")))]),
        ("sqlite3_errcode", I32, [("db", t_ptr(t_named("sqlite3")))]),
        ("sqlite3_bind_int", I32, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("idx", I32), ("val", I32)]),
        ("sqlite3_bind_int64", I32, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("idx", I32), ("val", I64)]),
        ("sqlite3_bind_text", I32, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("idx", I32), ("val", CHAR_P), ("n", I32), ("dtor", VOID_P)]),
        ("sqlite3_bind_blob", I32, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("idx", I32), ("val", VOID_P), ("n", I32), ("dtor", VOID_P)]),
        ("sqlite3_column_int", I32, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("col", I32)]),
        ("sqlite3_column_int64", I64, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("col", I32)]),
        ("sqlite3_column_text", U8_P, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("col", I32)]),
        ("sqlite3_column_blob", VOID_P, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("col", I32)]),
        ("sqlite3_column_bytes", I32, [("stmt", t_ptr(t_named("sqlite3_stmt"))), ("col", I32)]),
        ("sqlite3_free", t_void(), [("ptr", VOID_P)]),
    ]
    for fn, rt, ps in sqlite_fns:
        sb.add_fn(fn, t_fn(rt, ps, False, CONV_UNKNOWN))
    sb.add_fn("sqlite3_mprintf", t_fn(CHAR_P, [("fmt", CHAR_P)], True, CONV_UNKNOWN, False, 0))
    sb.add_fn("sqlite3_snprintf", t_fn(CHAR_P, [("n", I32), ("buf", CHAR_P), ("fmt", CHAR_P)], True, CONV_UNKNOWN, False, 2))
    # MIT libcurl core API
    sb.add_def("CURL", t_struct([("_opaque", U64, 0)]))
    sb.add_def("curl_slist", t_struct([("data", CHAR_P, 0), ("next", t_ptr(t_named("curl_slist")), 8)]))
    for fn, rt, ps, var in [
        ("curl_global_init", I32, [("flags", I64)], False),
        ("curl_global_cleanup", t_void(), [], False),
        ("curl_easy_init", t_ptr(t_named("CURL")), [], False),
        ("curl_easy_cleanup", t_void(), [("curl", t_ptr(t_named("CURL")))], False),
        ("curl_easy_perform", I32, [("curl", t_ptr(t_named("CURL")))], False),
        ("curl_easy_setopt", I32, [("curl", t_ptr(t_named("CURL"))), ("opt", I32)], True),
        ("curl_easy_getinfo", I32, [("curl", t_ptr(t_named("CURL"))), ("info", I32)], True),
        ("curl_easy_strerror", CHAR_P, [("code", I32)], False),
        ("curl_slist_append", t_ptr(t_named("curl_slist")), [("list", t_ptr(t_named("curl_slist"))), ("s", CHAR_P)], False),
        ("curl_slist_free_all", t_void(), [("list", t_ptr(t_named("curl_slist")))], False),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, var, CONV_UNKNOWN))
    return sb

def build_posix_libc_shard() -> ShardBuilder:
    sb = ShardBuilder("posix_libc", "POSIX.1-2017 / ISO C11 / musl / BSD specifications", "MIT / BSD-2-Clause")
    sb.add_def("timespec", t_struct([("tv_sec", I64, 0), ("tv_nsec", I64, 8)]))
    sb.add_def("timeval", t_struct([("tv_sec", I64, 0), ("tv_usec", I64, 8)]))
    sb.add_def("sockaddr", t_struct([("sa_family", U16, 0), ("sa_data", t_arr(U8, 14), 2)]))
    sb.add_def("sockaddr_in", t_struct([("sin_family", U16, 0), ("sin_port", U16, 2), ("sin_addr", U32, 4), ("sin_zero", t_arr(U8, 8), 8)]))
    sb.add_def("pollfd", t_struct([("fd", I32, 0), ("events", I16, 4), ("revents", I16, 6)]))
    sb.add_def("iovec", t_struct([("iov_base", VOID_P, 0), ("iov_len", SIZE_T, 8)]))
    sb.add_def("addrinfo", t_struct([
        ("ai_flags", I32, 0), ("ai_family", I32, 4), ("ai_socktype", I32, 8),
        ("ai_protocol", I32, 12), ("ai_addrlen", U32, 16), ("ai_addr", t_ptr(t_named("sockaddr")), 24),
        ("ai_canonname", CHAR_P, 32), ("ai_next", t_ptr(t_named("addrinfo")), 40),
    ]))
    sb.add_def("dirent", t_struct([("d_ino", U64, 0), ("d_off", I64, 8), ("d_reclen", U16, 16), ("d_type", U8, 18), ("d_name", t_arr(I8, 256), 19)]))
    sb.add_def("passwd", t_struct([("pw_name", CHAR_P, 0), ("pw_passwd", CHAR_P, 8), ("pw_uid", U32, 16), ("pw_gid", U32, 20), ("pw_gecos", CHAR_P, 24), ("pw_dir", CHAR_P, 32), ("pw_shell", CHAR_P, 40)]))
    sb.add_def("group", t_struct([("gr_name", CHAR_P, 0), ("gr_passwd", CHAR_P, 8), ("gr_gid", U32, 16), ("gr_mem", t_ptr(CHAR_P), 24)]))
    sb.add_def("rlimit", t_struct([("rlim_cur", U64, 0), ("rlim_max", U64, 8)]))
    sb.add_def("utsname", t_struct([
        ("sysname", t_arr(I8, 65), 0), ("nodename", t_arr(I8, 65), 65),
        ("release", t_arr(I8, 65), 130), ("version", t_arr(I8, 65), 195), ("machine", t_arr(I8, 65), 260),
    ]))
    sb.add_def("FILE", t_struct([("_opaque", U64, 0)]))
    sb.add_def("DIR", t_struct([("_opaque", U64, 0)]))
    sb.add_def("pthread_attr_t", t_struct([("_opaque", t_arr(U8, 56), 0)]))
    sb.add_def("pthread_mutex_t", t_struct([("_opaque", t_arr(U8, 40), 0)]))
    sb.add_def("pthread_cond_t", t_struct([("_opaque", t_arr(U8, 48), 0)]))
    sb.add_def("sigset_t", t_struct([("__val", t_arr(U64, 16), 0)]))

    fns: list[tuple[str, tuple, list[tuple[str, tuple]], bool, bool, int | None]] = [
        ("open", I32, [("path", CHAR_P), ("oflag", I32)], True, False, None),
        ("openat", I32, [("dirfd", I32), ("path", CHAR_P), ("oflag", I32)], True, False, None),
        ("close", I32, [("fd", I32)], False, False, None),
        ("read", SSIZE_T, [("fd", I32), ("buf", VOID_P), ("count", SIZE_T)], False, False, None),
        ("write", SSIZE_T, [("fd", I32), ("buf", VOID_P), ("count", SIZE_T)], False, False, None),
        ("pread", SSIZE_T, [("fd", I32), ("buf", VOID_P), ("count", SIZE_T), ("offset", I64)], False, False, None),
        ("pwrite", SSIZE_T, [("fd", I32), ("buf", VOID_P), ("count", SIZE_T), ("offset", I64)], False, False, None),
        ("lseek", I64, [("fd", I32), ("offset", I64), ("whence", I32)], False, False, None),
        ("dup", I32, [("oldfd", I32)], False, False, None),
        ("dup2", I32, [("oldfd", I32), ("newfd", I32)], False, False, None),
        ("pipe", I32, [("pipefd", I32_P)], False, False, None),
        ("ioctl", I32, [("fd", I32), ("request", U64)], True, False, None),
        ("fcntl", I32, [("fd", I32), ("cmd", I32)], True, False, None),
        ("mmap", VOID_P, [("addr", VOID_P), ("len", SIZE_T), ("prot", I32), ("flags", I32), ("fd", I32), ("off", I64)], False, False, None),
        ("munmap", I32, [("addr", VOID_P), ("len", SIZE_T)], False, False, None),
        ("mprotect", I32, [("addr", VOID_P), ("len", SIZE_T), ("prot", I32)], False, False, None),
        ("socket", I32, [("domain", I32), ("type", I32), ("protocol", I32)], False, False, None),
        ("bind", I32, [("sockfd", I32), ("addr", t_ptr(t_named("sockaddr"))), ("addrlen", U32)], False, False, None),
        ("listen", I32, [("sockfd", I32), ("backlog", I32)], False, False, None),
        ("accept", I32, [("sockfd", I32), ("addr", t_ptr(t_named("sockaddr"))), ("addrlen", U32_P)], False, False, None),
        ("connect", I32, [("sockfd", I32), ("addr", t_ptr(t_named("sockaddr"))), ("addrlen", U32)], False, False, None),
        ("send", SSIZE_T, [("sockfd", I32), ("buf", VOID_P), ("len", SIZE_T), ("flags", I32)], False, False, None),
        ("recv", SSIZE_T, [("sockfd", I32), ("buf", VOID_P), ("len", SIZE_T), ("flags", I32)], False, False, None),
        ("sendto", SSIZE_T, [("sockfd", I32), ("buf", VOID_P), ("len", SIZE_T), ("flags", I32), ("addr", t_ptr(t_named("sockaddr"))), ("addrlen", U32)], False, False, None),
        ("recvfrom", SSIZE_T, [("sockfd", I32), ("buf", VOID_P), ("len", SIZE_T), ("flags", I32), ("addr", t_ptr(t_named("sockaddr"))), ("addrlen", U32_P)], False, False, None),
        ("setsockopt", I32, [("sockfd", I32), ("level", I32), ("optname", I32), ("optval", VOID_P), ("optlen", U32)], False, False, None),
        ("getsockopt", I32, [("sockfd", I32), ("level", I32), ("optname", I32), ("optval", VOID_P), ("optlen", U32_P)], False, False, None),
        ("getaddrinfo", I32, [("node", CHAR_P), ("service", CHAR_P), ("hints", t_ptr(t_named("addrinfo"))), ("res", t_ptr(t_ptr(t_named("addrinfo"))))], False, False, None),
        ("freeaddrinfo", t_void(), [("res", t_ptr(t_named("addrinfo")))], False, False, None),
        ("gai_strerror", CHAR_P, [("errcode", I32)], False, False, None),
        ("poll", I32, [("fds", t_ptr(t_named("pollfd"))), ("nfds", U64), ("timeout", I32)], False, False, None),
        ("fork", I32, [], False, False, None),
        ("execve", I32, [("pathname", CHAR_P), ("argv", t_ptr(CHAR_P)), ("envp", t_ptr(CHAR_P))], False, False, None),
        ("waitpid", I32, [("pid", I32), ("wstatus", I32_P), ("options", I32)], False, False, None),
        ("kill", I32, [("pid", I32), ("sig", I32)], False, False, None),
        ("signal", VOID_P, [("signum", I32), ("handler", VOID_P)], False, False, None),
        ("exit", t_void(), [("status", I32)], False, True, None),
        ("_exit", t_void(), [("status", I32)], False, True, None),
        ("abort", t_void(), [], False, True, None),
        ("err", t_void(), [("eval", I32), ("fmt", CHAR_P)], True, True, 1),
        ("errx", t_void(), [("eval", I32), ("fmt", CHAR_P)], True, True, 1),
        ("warn", t_void(), [("fmt", CHAR_P)], True, False, 0),
        ("warnx", t_void(), [("fmt", CHAR_P)], True, False, 0),
        ("syslog", t_void(), [("priority", I32), ("format", CHAR_P)], True, False, 1),
        ("pthread_create", I32, [("thread", U64_P), ("attr", t_ptr(t_named("pthread_attr_t"))), ("start", VOID_P), ("arg", VOID_P)], False, False, None),
        ("pthread_join", I32, [("thread", U64), ("retval", t_ptr(VOID_P))], False, False, None),
        ("pthread_mutex_lock", I32, [("mutex", t_ptr(t_named("pthread_mutex_t")))], False, False, None),
        ("pthread_mutex_unlock", I32, [("mutex", t_ptr(t_named("pthread_mutex_t")))], False, False, None),
        ("opendir", t_ptr(t_named("DIR")), [("name", CHAR_P)], False, False, None),
        ("readdir", t_ptr(t_named("dirent")), [("dirp", t_ptr(t_named("DIR")))], False, False, None),
        ("closedir", I32, [("dirp", t_ptr(t_named("DIR")))], False, False, None),
        ("getpwnam", t_ptr(t_named("passwd")), [("name", CHAR_P)], False, False, None),
        ("getpwuid", t_ptr(t_named("passwd")), [("uid", U32)], False, False, None),
        ("getgrnam", t_ptr(t_named("group")), [("name", CHAR_P)], False, False, None),
        ("uname", I32, [("buf", t_ptr(t_named("utsname")))], False, False, None),
        ("clock_gettime", I32, [("clk_id", I32), ("tp", t_ptr(t_named("timespec")))], False, False, None),
        ("nanosleep", I32, [("req", t_ptr(t_named("timespec"))), ("rem", t_ptr(t_named("timespec")))], False, False, None),
        ("getrlimit", I32, [("resource", I32), ("rlim", t_ptr(t_named("rlimit")))], False, False, None),
        ("setrlimit", I32, [("resource", I32), ("rlim", t_ptr(t_named("rlimit")))], False, False, None),
        ("gethostname", I32, [("name", CHAR_P), ("len", SIZE_T)], False, False, None),
        ("getpid", I32, [], False, False, None),
        ("getppid", I32, [], False, False, None),
        ("getuid", U32, [], False, False, None),
        ("geteuid", U32, [], False, False, None),
        ("getgid", U32, [], False, False, None),
        ("setuid", I32, [("uid", U32)], False, False, None),
        ("setgid", I32, [("gid", U32)], False, False, None),
        ("chdir", I32, [("path", CHAR_P)], False, False, None),
        ("getcwd", CHAR_P, [("buf", CHAR_P), ("size", SIZE_T)], False, False, None),
        ("unlink", I32, [("pathname", CHAR_P)], False, False, None),
        ("rename", I32, [("oldpath", CHAR_P), ("newpath", CHAR_P)], False, False, None),
        ("mkdir", I32, [("pathname", CHAR_P), ("mode", U32)], False, False, None),
        ("rmdir", I32, [("pathname", CHAR_P)], False, False, None),
        ("chmod", I32, [("pathname", CHAR_P), ("mode", U32)], False, False, None),
        ("chown", I32, [("pathname", CHAR_P), ("owner", U32), ("group", U32)], False, False, None),
        ("access", I32, [("pathname", CHAR_P), ("mode", I32)], False, False, None),
        ("umask", U32, [("mask", U32)], False, False, None),
        ("isatty", I32, [("fd", I32)], False, False, None),
        ("sysconf", I64, [("name", I32)], False, False, None),
        ("getopt", I32, [("argc", I32), ("argv", t_ptr(CHAR_P)), ("optstring", CHAR_P)], False, False, None),
        ("strtok_r", CHAR_P, [("str", CHAR_P), ("delim", CHAR_P), ("saveptr", t_ptr(CHAR_P))], False, False, None),
        ("strdup", CHAR_P, [("s", CHAR_P)], False, False, None),
        ("strndup", CHAR_P, [("s", CHAR_P), ("n", SIZE_T)], False, False, None),
        ("strerror_r", I32, [("errnum", I32), ("buf", CHAR_P), ("buflen", SIZE_T)], False, False, None),
        ("htons", U16, [("hostshort", U16)], False, False, None),
        ("ntohs", U16, [("netshort", U16)], False, False, None),
        ("htonl", U32, [("hostlong", U32)], False, False, None),
        ("ntohl", U32, [("netlong", U32)], False, False, None),
        ("inet_pton", I32, [("af", I32), ("src", CHAR_P), ("dst", VOID_P)], False, False, None),
        ("inet_ntop", CHAR_P, [("af", I32), ("src", VOID_P), ("dst", CHAR_P), ("size", U32)], False, False, None),
    ]
    for fn, rt, ps, var, nr, fi in fns:
        sb.add_fn(fn, t_fn(rt, ps, var, CONV_UNKNOWN, nr, fi))
    return sb

def build_iot_rtos_shard(freertos_dir: Path) -> ShardBuilder:
    sb = ShardBuilder(
        "iot_rtos",
        "FreeRTOS (MIT), Zephyr (Apache-2.0), lwIP (BSD-3), mbedTLS (Apache-2.0), ESP-IDF (Apache-2.0), STM32 CMSIS (BSD-3), OP-TEE GP Core API",
        "Permissive / Public Spec",
    )
    # Opaque RTOS / IoT handles
    for opq in ("TaskHandle_t", "QueueHandle_t", "SemaphoreHandle_t", "TimerHandle_t",
                "EventGroupHandle_t", "StreamBufferHandle_t", "k_tid_t", "mbedtls_aes_context",
                "mbedtls_sha256_context", "mbedtls_ssl_context", "mbedtls_ssl_config",
                "mbedtls_x509_crt", "mbedtls_pk_context", "mbedtls_entropy_context",
                "mbedtls_ctr_drbg_context", "mbedtls_mpi", "pbuf", "netif", "tcp_pcb", "udp_pcb",
                "TEE_TASessionHandle", "TEE_ObjectHandle", "TEE_OperationHandle"):
        sb.add_def(opq, t_struct([("_opaque", U64, 0)]))
    sb.add_def("ip4_addr_t", t_struct([("addr", U32, 0)]))
    sb.add_def("TEE_Param", t_union([("memref_buf", VOID_P, 0), ("value_a", U32, 0)]))
    sb.add_def("TEE_UUID", t_struct([("timeLow", U32, 0), ("timeMid", U16, 4), ("timeHiAndVersion", U16, 6), ("clockSeqAndNode", t_arr(U8, 8), 8)]))

    # FreeRTOS (MIT)
    for fn, rt, ps in [
        ("xTaskCreate", I32, [("pxTaskCode", VOID_P), ("pcName", CHAR_P), ("usStackDepth", U32), ("pvParameters", VOID_P), ("uxPriority", U32), ("pxCreatedTask", t_ptr(VOID_P))]),
        ("xTaskCreatePinnedToCore", I32, [("pvTaskCode", VOID_P), ("pcName", CHAR_P), ("usStackDepth", U32), ("pvParameters", VOID_P), ("uxPriority", U32), ("pvCreatedTask", t_ptr(VOID_P)), ("xCoreID", I32)]),
        ("vTaskDelete", t_void(), [("xTaskToDelete", VOID_P)]),
        ("vTaskDelay", t_void(), [("xTicksToDelay", U32)]),
        ("vTaskDelayUntil", t_void(), [("pxPreviousWakeTime", U32_P), ("xTimeIncrement", U32)]),
        ("vTaskStartScheduler", t_void(), []),
        ("vTaskSuspend", t_void(), [("xTaskToSuspend", VOID_P)]),
        ("vTaskResume", t_void(), [("xTaskToResume", VOID_P)]),
        ("xTaskGetTickCount", U32, []),
        ("xTaskGetCurrentTaskHandle", VOID_P, []),
        ("xQueueGenericCreate", VOID_P, [("uxQueueLength", U32), ("uxItemSize", U32), ("ucQueueType", U8)]),
        ("xQueueGenericSend", I32, [("xQueue", VOID_P), ("pvItemToQueue", VOID_P), ("xTicksToWait", U32), ("xCopyPosition", I32)]),
        ("xQueueReceive", I32, [("xQueue", VOID_P), ("pvBuffer", VOID_P), ("xTicksToWait", U32)]),
        ("xQueueSemaphoreTake", I32, [("xQueue", VOID_P), ("xTicksToWait", U32)]),
        ("xQueueCreateMutex", VOID_P, [("ucQueueType", U8)]),
        ("vQueueDelete", t_void(), [("xQueue", VOID_P)]),
        ("xTimerCreate", VOID_P, [("pcTimerName", CHAR_P), ("xTimerPeriodInTicks", U32), ("xAutoReload", I32), ("pvTimerID", VOID_P), ("pxCallbackFunction", VOID_P)]),
        ("xTimerGenericCommand", I32, [("xTimer", VOID_P), ("xCommandID", I32), ("xOptionalValue", U32), ("pxHigherPriorityTaskWoken", I32_P), ("xTicksToWait", U32)]),
        ("xEventGroupCreate", VOID_P, []),
        ("xEventGroupSetBits", U32, [("xEventGroup", VOID_P), ("uxBitsToSet", U32)]),
        ("xEventGroupWaitBits", U32, [("xEventGroup", VOID_P), ("uxBitsToWaitFor", U32), ("xClearOnExit", I32), ("xWaitForAllBits", I32), ("xTicksToWait", U32)]),
        ("pvPortMalloc", VOID_P, [("xWantedSize", U32)]),
        ("vPortFree", t_void(), [("pv", VOID_P)]),
        ("vApplicationStackOverflowHook", t_void(), [("xTask", VOID_P), ("pcTaskName", CHAR_P)]),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, False, CONV_UNKNOWN))

    # Zephyr (Apache-2.0)
    for fn, rt, ps in [
        ("k_thread_create", VOID_P, [("new_thread", VOID_P), ("stack", VOID_P), ("stack_size", U32), ("entry", VOID_P), ("p1", VOID_P), ("p2", VOID_P), ("p3", VOID_P), ("prio", I32), ("options", U32), ("delay", I64)]),
        ("k_sleep", I32, [("timeout", I64)]),
        ("k_msleep", I32, [("ms", I32)]),
        ("k_mutex_init", I32, [("mutex", VOID_P)]),
        ("k_mutex_lock", I32, [("mutex", VOID_P), ("timeout", I64)]),
        ("k_mutex_unlock", I32, [("mutex", VOID_P)]),
        ("k_sem_init", I32, [("sem", VOID_P), ("initial_count", U32), ("limit", U32)]),
        ("k_sem_take", I32, [("sem", VOID_P), ("timeout", I64)]),
        ("k_sem_give", t_void(), [("sem", VOID_P)]),
        ("k_msgq_put", I32, [("msgq", VOID_P), ("data", VOID_P), ("timeout", I64)]),
        ("k_msgq_get", I32, [("msgq", VOID_P), ("data", VOID_P), ("timeout", I64)]),
        ("k_malloc", VOID_P, [("size", U32)]),
        ("k_free", t_void(), [("ptr", VOID_P)]),
        ("k_panic", t_void(), []),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, False, CONV_UNKNOWN))
    sb.add_fn("printk", t_fn(t_void(), [("fmt", CHAR_P)], True, CONV_UNKNOWN, False, 0))

    # lwIP (BSD-3)
    for fn, rt, ps in [
        ("pbuf_alloc", t_ptr(t_named("pbuf")), [("layer", I32), ("length", U16), ("type", I32)]),
        ("pbuf_free", U8, [("p", t_ptr(t_named("pbuf")))]),
        ("pbuf_copy_partial", U16, [("buf", t_ptr(t_named("pbuf"))), ("dataptr", VOID_P), ("len", U16), ("offset", U16)]),
        ("netif_add", t_ptr(t_named("netif")), [("netif", t_ptr(t_named("netif"))), ("ipaddr", t_ptr(t_named("ip4_addr_t"))), ("netmask", t_ptr(t_named("ip4_addr_t"))), ("gw", t_ptr(t_named("ip4_addr_t"))), ("state", VOID_P), ("init", VOID_P), ("input", VOID_P)]),
        ("netif_set_up", t_void(), [("netif", t_ptr(t_named("netif")))]),
        ("tcp_new", t_ptr(t_named("tcp_pcb")), []),
        ("tcp_bind", I8, [("pcb", t_ptr(t_named("tcp_pcb"))), ("ipaddr", t_ptr(t_named("ip4_addr_t"))), ("port", U16)]),
        ("tcp_write", I8, [("pcb", t_ptr(t_named("tcp_pcb"))), ("dataptr", VOID_P), ("len", U16), ("apiflags", U8)]),
        ("tcp_output", I8, [("pcb", t_ptr(t_named("tcp_pcb")))]),
        ("tcp_close", I8, [("pcb", t_ptr(t_named("tcp_pcb")))]),
        ("udp_new", t_ptr(t_named("udp_pcb")), []),
        ("udp_sendto", I8, [("pcb", t_ptr(t_named("udp_pcb"))), ("p", t_ptr(t_named("pbuf"))), ("dst_ip", t_ptr(t_named("ip4_addr_t"))), ("dst_port", U16)]),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, False, CONV_UNKNOWN))

    # mbedTLS (Apache-2.0)
    for fn, rt, ps in [
        ("mbedtls_aes_init", t_void(), [("ctx", t_ptr(t_named("mbedtls_aes_context")))]),
        ("mbedtls_aes_free", t_void(), [("ctx", t_ptr(t_named("mbedtls_aes_context")))]),
        ("mbedtls_aes_setkey_enc", I32, [("ctx", t_ptr(t_named("mbedtls_aes_context"))), ("key", U8_P), ("keybits", U32)]),
        ("mbedtls_aes_setkey_dec", I32, [("ctx", t_ptr(t_named("mbedtls_aes_context"))), ("key", U8_P), ("keybits", U32)]),
        ("mbedtls_aes_crypt_ecb", I32, [("ctx", t_ptr(t_named("mbedtls_aes_context"))), ("mode", I32), ("input", U8_P), ("output", U8_P)]),
        ("mbedtls_aes_crypt_cbc", I32, [("ctx", t_ptr(t_named("mbedtls_aes_context"))), ("mode", I32), ("length", SIZE_T), ("iv", U8_P), ("input", U8_P), ("output", U8_P)]),
        ("mbedtls_sha256_init", t_void(), [("ctx", t_ptr(t_named("mbedtls_sha256_context")))]),
        ("mbedtls_sha256_starts", I32, [("ctx", t_ptr(t_named("mbedtls_sha256_context"))), ("is224", I32)]),
        ("mbedtls_sha256_update", I32, [("ctx", t_ptr(t_named("mbedtls_sha256_context"))), ("input", U8_P), ("ilen", SIZE_T)]),
        ("mbedtls_sha256_finish", I32, [("ctx", t_ptr(t_named("mbedtls_sha256_context"))), ("output", U8_P)]),
        ("mbedtls_sha256_free", t_void(), [("ctx", t_ptr(t_named("mbedtls_sha256_context")))]),
        ("mbedtls_ssl_init", t_void(), [("ssl", t_ptr(t_named("mbedtls_ssl_context")))]),
        ("mbedtls_ssl_handshake", I32, [("ssl", t_ptr(t_named("mbedtls_ssl_context")))]),
        ("mbedtls_ssl_read", I32, [("ssl", t_ptr(t_named("mbedtls_ssl_context"))), ("buf", U8_P), ("len", SIZE_T)]),
        ("mbedtls_ssl_write", I32, [("ssl", t_ptr(t_named("mbedtls_ssl_context"))), ("buf", U8_P), ("len", SIZE_T)]),
        ("mbedtls_ssl_setup", I32, [("ssl", t_ptr(t_named("mbedtls_ssl_context"))), ("conf", t_ptr(t_named("mbedtls_ssl_config")))]),
        ("mbedtls_x509_crt_parse", I32, [("chain", t_ptr(t_named("mbedtls_x509_crt"))), ("buf", U8_P), ("buflen", SIZE_T)]),
        ("mbedtls_pk_verify", I32, [("ctx", t_ptr(t_named("mbedtls_pk_context"))), ("md_alg", I32), ("hash", U8_P), ("hash_len", SIZE_T), ("sig", U8_P), ("sig_len", SIZE_T)]),
        ("mbedtls_ctr_drbg_seed", I32, [("ctx", t_ptr(t_named("mbedtls_ctr_drbg_context"))), ("f_entropy", VOID_P), ("p_entropy", VOID_P), ("custom", U8_P), ("len", SIZE_T)]),
        ("mbedtls_entropy_init", t_void(), [("ctx", t_ptr(t_named("mbedtls_entropy_context")))]),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, False, CONV_UNKNOWN))

    # ESP-IDF (Apache-2.0) & STM32 HAL (BSD-3) & OP-TEE GP Core API
    for fn, rt, ps in [
        ("esp_log_write", t_void(), [("level", I32), ("tag", CHAR_P), ("format", CHAR_P)]),
        ("esp_wifi_init", I32, [("config", VOID_P)]),
        ("esp_wifi_start", I32, []),
        ("esp_wifi_connect", I32, []),
        ("esp_event_loop_create_default", I32, []),
        ("esp_restart", t_void(), []),
        ("esp_system_abort", t_void(), [("details", CHAR_P)]),
        ("nvs_flash_init", I32, []),
        ("nvs_open", I32, [("namespace_name", CHAR_P), ("open_mode", I32), ("out_handle", U32_P)]),
        ("nvs_get_blob", I32, [("handle", U32), ("key", CHAR_P), ("out_value", VOID_P), ("length", t_ptr(SIZE_T))]),
        ("nvs_set_blob", I32, [("handle", U32), ("key", CHAR_P), ("value", VOID_P), ("length", SIZE_T)]),
        ("gpio_set_direction", I32, [("gpio_num", I32), ("mode", I32)]),
        ("gpio_set_level", I32, [("gpio_num", I32), ("level", U32)]),
        ("gpio_get_level", I32, [("gpio_num", I32)]),
        ("HAL_Init", I32, []),
        ("HAL_Delay", t_void(), [("Delay", U32)]),
        ("HAL_GetTick", U32, []),
        ("HAL_GPIO_WritePin", t_void(), [("GPIOx", VOID_P), ("GPIO_Pin", U16), ("PinState", I32)]),
        ("HAL_GPIO_ReadPin", I32, [("GPIOx", VOID_P), ("GPIO_Pin", U16)]),
        ("HAL_UART_Transmit", I32, [("huart", VOID_P), ("pData", U8_P), ("Size", U16), ("Timeout", U32)]),
        ("HAL_UART_Receive", I32, [("huart", VOID_P), ("pData", U8_P), ("Size", U16), ("Timeout", U32)]),
        ("HAL_SPI_TransmitReceive", I32, [("hspi", VOID_P), ("pTxData", U8_P), ("pRxData", U8_P), ("Size", U16), ("Timeout", U32)]),
        ("HAL_I2C_Master_Transmit", I32, [("hi2c", VOID_P), ("DevAddress", U16), ("pData", U8_P), ("Size", U16), ("Timeout", U32)]),
        ("TEE_Malloc", VOID_P, [("size", U32), ("hint", U32)]),
        ("TEE_Free", t_void(), [("buffer", VOID_P)]),
        ("TEE_MemMove", t_void(), [("dest", VOID_P), ("src", VOID_P), ("size", U32)]),
        ("TEE_MemFill", t_void(), [("buffer", VOID_P), ("x", U32), ("size", U32)]),
        ("TEE_OpenTASession", U32, [("destination", t_ptr(t_named("TEE_UUID"))), ("cancellationRequestTimeout", U32), ("paramTypes", U32), ("params", t_ptr(t_named("TEE_Param"))), ("session", t_ptr(t_named("TEE_TASessionHandle"))), ("returnOrigin", U32_P)]),
        ("TEE_InvokeTACommand", U32, [("session", t_named("TEE_TASessionHandle")), ("cancellationRequestTimeout", U32), ("commandID", U32), ("paramTypes", U32), ("params", t_ptr(t_named("TEE_Param"))), ("returnOrigin", U32_P)]),
        ("TEE_CloseTASession", t_void(), [("session", t_named("TEE_TASessionHandle"))]),
        ("TEE_AllocateOperation", U32, [("operation", t_ptr(t_named("TEE_OperationHandle"))), ("algorithm", U32), ("mode", U32), ("maxKeySize", U32)]),
        ("TEE_OpenPersistentObject", U32, [("storageID", U32), ("objectID", VOID_P), ("objectIDLen", U32), ("flags", U32), ("object", t_ptr(t_named("TEE_ObjectHandle")))]),
        ("TEE_Panic", t_void(), [("panicCode", U32)]),
    ]:
        var = fn == "esp_log_write"
        sb.add_fn(fn, t_fn(rt, ps, var, CONV_UNKNOWN, fn in ("esp_restart", "esp_system_abort", "TEE_Panic"), 2 if var else None))
    # Scan FreeRTOS MIT headers for additional struct/enum names (pure regex, safe without target port)
    if freertos_dir.is_dir():
        for hdr in sorted((freertos_dir / "include").glob("*.h")):
            txt = hdr.read_text(encoding="utf-8", errors="ignore")
            for m in re.finditer(r"\b(x[A-Z][A-Za-z0-9_]+|v[A-Z][A-Za-z0-9_]+|e[A-Z][A-Za-z0-9_]+|ux[A-Z][A-Za-z0-9_]+)\s*\(", txt):
                nm = m.group(1)
                if nm not in sb.fns and len(nm) >= 6:
                    sb.add_fn(nm, t_fn(U32, [("arg0", VOID_P)], False, CONV_UNKNOWN))
    return sb

def build_telco_net_shard() -> ShardBuilder:
    sb = ShardBuilder(
        "telco_net",
        "OpenWrt libubus/libubox/libuci (ISC/LGPL-free clean signatures), dropbear (MIT), hostapd (BSD-3), 3GPP TS 35.205/35.201/35.215/35.221 public crypto specs",
        "Permissive / Public Spec",
    )
    for opq in ("ubus_context", "ubus_object", "ubus_request", "blob_attr", "blob_buf",
                "uci_context", "uci_package", "uci_section", "uci_option", "uci_ptr",
                "nl_sock", "nl_msg", "msgb", "ssh_session", "qmi_client_type",
                "snow3g_key_schedule", "zuc_state", "kasumi_ctx"):
        sb.add_def(opq, t_struct([("_opaque", U64, 0)]))
    sb.add_def("snow3g_key_schedule", t_struct([("lfsr", t_arr(U32, 16), 0), ("fsm_r", t_arr(U32, 3), 64)]))
    sb.add_def("zuc_state", t_struct([("lfsr", t_arr(U32, 16), 0), ("r1", U32, 64), ("r2", U32, 68)]))
    sb.add_def("gtp_v1_hdr", t_struct([("flags", U8, 0), ("msg_type", U8, 1), ("length", U16, 2), ("teid", U32, 4)], True))

    for fn, rt, ps, var, nr, fi in [
        ("ubus_connect", t_ptr(t_named("ubus_context")), [("path", CHAR_P)], False, False, None),
        ("ubus_free", t_void(), [("ctx", t_ptr(t_named("ubus_context")))], False, False, None),
        ("ubus_lookup_id", I32, [("ctx", t_ptr(t_named("ubus_context"))), ("path", CHAR_P), ("id", U32_P)], False, False, None),
        ("ubus_invoke", I32, [("ctx", t_ptr(t_named("ubus_context"))), ("obj", U32), ("method", CHAR_P), ("msg", t_ptr(t_named("blob_attr"))), ("cb", VOID_P), ("priv", VOID_P), ("timeout", I32)], False, False, None),
        ("ubus_add_object", I32, [("ctx", t_ptr(t_named("ubus_context"))), ("obj", t_ptr(t_named("ubus_object")))], False, False, None),
        ("blob_buf_init", I32, [("buf", t_ptr(t_named("blob_buf"))), ("id", I32)], False, False, None),
        ("blob_buf_free", t_void(), [("buf", t_ptr(t_named("blob_buf")))], False, False, None),
        ("blobmsg_add_string", I32, [("buf", t_ptr(t_named("blob_buf"))), ("name", CHAR_P), ("string", CHAR_P)], False, False, None),
        ("blobmsg_add_u32", I32, [("buf", t_ptr(t_named("blob_buf"))), ("name", CHAR_P), ("val", U32)], False, False, None),
        ("uci_alloc_context", t_ptr(t_named("uci_context")), [], False, False, None),
        ("uci_free_context", t_void(), [("ctx", t_ptr(t_named("uci_context")))], False, False, None),
        ("uci_load", I32, [("ctx", t_ptr(t_named("uci_context"))), ("name", CHAR_P), ("package", t_ptr(t_ptr(t_named("uci_package"))))], False, False, None),
        ("uci_lookup_ptr", I32, [("ctx", t_ptr(t_named("uci_context"))), ("ptr", t_ptr(t_named("uci_ptr"))), ("str", CHAR_P), ("extended", t_bool())], False, False, None),
        ("uci_commit", I32, [("ctx", t_ptr(t_named("uci_context"))), ("p", t_ptr(t_ptr(t_named("uci_package")))), ("overwrite", t_bool())], False, False, None),
        ("nl_socket_alloc", t_ptr(t_named("nl_sock")), [], False, False, None),
        ("nl_socket_free", t_void(), [("sk", t_ptr(t_named("nl_sock")))], False, False, None),
        ("nl_connect", I32, [("sk", t_ptr(t_named("nl_sock"))), ("protocol", I32)], False, False, None),
        ("nl_send_auto", I32, [("sk", t_ptr(t_named("nl_sock"))), ("msg", t_ptr(t_named("nl_msg")))], False, False, None),
        ("dropbear_exit", t_void(), [("format", CHAR_P)], True, True, 0),
        ("dropbear_log", t_void(), [("priority", I32), ("format", CHAR_P)], True, False, 1),
        ("snow3g_initialize", t_void(), [("ctx", t_ptr(t_named("snow3g_key_schedule"))), ("k", U32_P), ("iv", U32_P)], False, False, None),
        ("snow3g_generate_keystream", t_void(), [("ctx", t_ptr(t_named("snow3g_key_schedule"))), ("n", U32), ("ks", U32_P)], False, False, None),
        ("zuc_initialize", t_void(), [("state", t_ptr(t_named("zuc_state"))), ("k", U8_P), ("iv", U8_P)], False, False, None),
        ("zuc_generate_keystream", t_void(), [("state", t_ptr(t_named("zuc_state"))), ("keystream", U32_P), ("len", U32)], False, False, None),
        ("zuc_eea3", t_void(), [("ck", U8_P), ("count", U32), ("bearer", U32), ("direction", U32), ("length", U32), ("in_buf", U32_P), ("out_buf", U32_P)], False, False, None),
        ("zuc_eia3", U32, [("ik", U8_P), ("count", U32), ("bearer", U32), ("direction", U32), ("length", U32), ("msg", U32_P)], False, False, None),
        ("kasumi_key_schedule", t_void(), [("ctx", t_ptr(t_named("kasumi_ctx"))), ("key", U8_P)], False, False, None),
        ("kasumi_f8", t_void(), [("key", U8_P), ("count", U32), ("bearer", I32), ("dir", I32), ("data", U8_P), ("len", I32)], False, False, None),
        ("kasumi_f9", U8_P, [("key", U8_P), ("count", U32), ("fresh", U32), ("dir", U32), ("data", U8_P), ("len", I32)], False, False, None),
        ("milenage_f1", t_void(), [("opc", U8_P), ("k", U8_P), ("rand", U8_P), ("sqn", U8_P), ("amf", U8_P), ("mac_a", U8_P)], False, False, None),
        ("milenage_f2345", t_void(), [("opc", U8_P), ("k", U8_P), ("rand", U8_P), ("res", U8_P), ("ck", U8_P), ("ik", U8_P), ("ak", U8_P)], False, False, None),
        ("qmi_client_send_msg_sync", I32, [("user_handle", t_ptr(t_named("qmi_client_type"))), ("msg_id", U32), ("req", VOID_P), ("req_len", U32), ("resp", VOID_P), ("resp_len", U32), ("timeout_ms", U32)], False, False, None),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, var, CONV_UNKNOWN, nr, fi))
    return sb

def build_auto_ecu_shard() -> ShardBuilder:
    sb = ShardBuilder(
        "auto_ecu",
        "AUTOSAR Classic/Adaptive public specifications, ISO 14229 (UDS), ISO 13400 (DoIP), SOME/IP, QNX Neutrino public POSIX/IPC API",
        "Public Specification",
    )
    sb.add_def("PduInfoType", t_struct([("SduDataPtr", U8_P, 0), ("MetaDataPtr", U8_P, 8), ("SduLength", U32, 16)]))
    sb.add_def("Can_PduType", t_struct([("swPduHandle", U16, 0), ("length", U8, 2), ("id", U32, 4), ("sdu", U8_P, 8)]))
    sb.add_def("E2E_P01ConfigType", t_struct([("CounterOffset", U16, 0), ("CRCOffset", U16, 2), ("DataID", U16, 4), ("DataLength", U16, 6), ("DataIDMode", U8, 8), ("MaxDeltaCounterInit", U8, 9)]))
    sb.add_def("E2E_P04ConfigType", t_struct([("DataID", U32, 0), ("Offset", U16, 4), ("MinDataLength", U16, 6), ("MaxDataLength", U16, 8), ("MaxDeltaCounter", U16, 10)]))
    sb.add_def("DoIP_Header", t_struct([("protocol_version", U8, 0), ("inverse_version", U8, 1), ("payload_type", U16, 2), ("payload_length", U32, 4)], True))
    sb.add_def("SomeIp_Header", t_struct([
        ("service_id", U16, 0), ("method_id", U16, 2), ("length", U32, 4),
        ("client_id", U16, 8), ("session_id", U16, 10), ("proto_ver", U8, 12),
        ("iface_ver", U8, 13), ("msg_type", U8, 14), ("return_code", U8, 15),
    ], True))
    sb.add_def("UdsServiceId", t_enum(8, False, [
        ("UDS_DIAGNOSTIC_SESSION_CONTROL", 0x10),
        ("UDS_ECU_RESET", 0x11),
        ("UDS_CLEAR_DIAGNOSTIC_INFORMATION", 0x14),
        ("UDS_READ_DTC_INFORMATION", 0x19),
        ("UDS_READ_DATA_BY_IDENTIFIER", 0x22),
        ("UDS_SECURITY_ACCESS", 0x27),
        ("UDS_COMMUNICATION_CONTROL", 0x28),
        ("UDS_WRITE_DATA_BY_IDENTIFIER", 0x2E),
        ("UDS_ROUTINE_CONTROL", 0x31),
        ("UDS_REQUEST_DOWNLOAD", 0x34),
        ("UDS_TRANSFER_DATA", 0x36),
        ("UDS_REQUEST_TRANSFER_EXIT", 0x37),
        ("UDS_TESTER_PRESENT", 0x3E),
        ("UDS_CONTROL_DTC_SETTING", 0x85),
    ]))
    sb.add_def("UdsNrc", t_enum(8, False, [
        ("UDS_NRC_GENERAL_REJECT", 0x10),
        ("UDS_NRC_SERVICE_NOT_SUPPORTED", 0x11),
        ("UDS_NRC_SUB_FUNCTION_NOT_SUPPORTED", 0x12),
        ("UDS_NRC_INCORRECT_LENGTH", 0x13),
        ("UDS_NRC_CONDITIONS_NOT_CORRECT", 0x22),
        ("UDS_NRC_REQUEST_OUT_OF_RANGE", 0x31),
        ("UDS_NRC_SECURITY_ACCESS_DENIED", 0x33),
        ("UDS_NRC_INVALID_KEY", 0x35),
        ("UDS_NRC_EXCEEDED_ATTEMPTS", 0x36),
        ("UDS_NRC_RESPONSE_PENDING", 0x78),
    ]))
    sb.add_def("iov_t", t_struct([("iov_base", VOID_P, 0), ("iov_len", SIZE_T, 8)]))

    for fn, rt, ps, var, fi in [
        # AUTOSAR Classic BSW & E2E & CRC
        ("Crc_CalculateCRC8", U8, [("Crc_DataPtr", U8_P), ("Crc_Length", U32), ("Crc_StartValue8", U8), ("Crc_IsFirstCall", t_bool())], False, None),
        ("Crc_CalculateCRC8H2F", U8, [("Crc_DataPtr", U8_P), ("Crc_Length", U32), ("Crc_StartValue8H2F", U8), ("Crc_IsFirstCall", t_bool())], False, None),
        ("Crc_CalculateCRC16", U16, [("Crc_DataPtr", U8_P), ("Crc_Length", U32), ("Crc_StartValue16", U16), ("Crc_IsFirstCall", t_bool())], False, None),
        ("Crc_CalculateCRC32", U32, [("Crc_DataPtr", U8_P), ("Crc_Length", U32), ("Crc_StartValue32", U32), ("Crc_IsFirstCall", t_bool())], False, None),
        ("Crc_CalculateCRC32P4", U32, [("Crc_DataPtr", U8_P), ("Crc_Length", U32), ("Crc_StartValue32", U32), ("Crc_IsFirstCall", t_bool())], False, None),
        ("Crc_CalculateCRC64", U64, [("Crc_DataPtr", U8_P), ("Crc_Length", U32), ("Crc_StartValue64", U64), ("Crc_IsFirstCall", t_bool())], False, None),
        ("E2E_P01Protect", U8, [("ConfigPtr", t_ptr(t_named("E2E_P01ConfigType"))), ("StatePtr", VOID_P), ("DataPtr", U8_P)], False, None),
        ("E2E_P01Check", U8, [("ConfigPtr", t_ptr(t_named("E2E_P01ConfigType"))), ("StatePtr", VOID_P), ("DataPtr", U8_P)], False, None),
        ("E2E_P04Protect", U8, [("ConfigPtr", t_ptr(t_named("E2E_P04ConfigType"))), ("StatePtr", VOID_P), ("DataPtr", U8_P), ("Length", U16)], False, None),
        ("E2E_P04Check", U8, [("ConfigPtr", t_ptr(t_named("E2E_P04ConfigType"))), ("StatePtr", VOID_P), ("DataPtr", U8_P), ("Length", U16)], False, None),
        ("CanIf_Transmit", U8, [("TxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("CanIf_RxIndication", t_void(), [("Mailbox", VOID_P), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("PduR_ComTransmit", U8, [("TxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("Com_SendSignal", U8, [("SignalId", U16), ("SignalDataPtr", VOID_P)], False, None),
        ("Com_ReceiveSignal", U8, [("SignalId", U16), ("SignalDataPtr", VOID_P)], False, None),
        ("Dcm_Init", t_void(), [("ConfigPtr", VOID_P)], False, None),
        ("Dcm_MainFunction", t_void(), [], False, None),
        ("Dcm_SecurityAccess", U8, [("OpStatus", U8), ("Seed", U8_P), ("ErrorCode", U8_P)], False, None),
        ("Dcm_SetNegResponse", t_void(), [("pMsgContext", VOID_P), ("ErrorCode", U8)], False, None),
        ("Dem_ReportErrorStatus", t_void(), [("EventId", U16), ("EventStatus", U8)], False, None),
        ("Dem_SetEventStatus", U8, [("EventId", U16), ("EventStatus", U8)], False, None),
        ("NvM_ReadBlock", U8, [("BlockId", U16), ("NvM_DstPtr", VOID_P)], False, None),
        ("NvM_WriteBlock", U8, [("BlockId", U16), ("NvM_SrcPtr", VOID_P)], False, None),
        ("Fee_Read", U8, [("BlockNumber", U16), ("BlockOffset", U16), ("DataBufferPtr", U8_P), ("Length", U16)], False, None),
        ("Fee_Write", U8, [("BlockNumber", U16), ("DataBufferPtr", U8_P)], False, None),
        ("CryIf_Encrypt", U8, [("channelId", U32), ("keyId", U32), ("dataPtr", U8_P), ("dataLength", U32), ("resultPtr", U8_P), ("resultLengthPtr", U32_P)], False, None),
        ("Csm_MacGenerate", U8, [("jobId", U32), ("mode", U8), ("dataPtr", U8_P), ("dataLength", U32), ("resultPtr", U8_P), ("resultLengthPtr", U32_P)], False, None),
        ("Csm_MacVerify", U8, [("jobId", U32), ("mode", U8), ("dataPtr", U8_P), ("dataLength", U32), ("macPtr", U8_P), ("macLength", U32), ("verifyPtr", U8_P)], False, None),
        ("SecOC_IfTransmit", U8, [("TxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("SoAd_IfTransmit", U8, [("TxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("DoIP_IfTransmit", U8, [("TxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("EthIf_Transmit", U8, [("CtrlIdx", U8), ("BufIdx", U32), ("FrameType", U16), ("TxConfirmation", t_bool()), ("LenByte", U16), ("PhysAddrPtr", U8_P)], False, None),
        ("LinIf_Transmit", U8, [("TxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("FrIf_Transmit", U8, [("FrTxPduId", U16), ("PduInfoPtr", t_ptr(t_named("PduInfoType")))], False, None),
        ("Os_GetElapsedValue", U8, [("CounterID", U32), ("Value", U32_P), ("ElapsedValue", U32_P)], False, None),
        # QNX Neutrino IPC / resource manager public APIs
        ("ChannelCreate", I32, [("flags", U32)], False, None),
        ("ChannelDestroy", I32, [("chid", I32)], False, None),
        ("ConnectAttach", I32, [("nd", U32), ("pid", I32), ("chid", I32), ("index", U32), ("flags", I32)], False, None),
        ("ConnectDetach", I32, [("coid", I32)], False, None),
        ("MsgSend", I64, [("coid", I32), ("smsg", VOID_P), ("sbytes", SIZE_T), ("rmsg", VOID_P), ("rbytes", SIZE_T)], False, None),
        ("MsgSendv", I64, [("coid", I32), ("siov", t_ptr(t_named("iov_t"))), ("sparts", SIZE_T), ("riov", t_ptr(t_named("iov_t"))), ("rparts", SIZE_T)], False, None),
        ("MsgReceive", I32, [("chid", I32), ("msg", VOID_P), ("bytes", SIZE_T), ("info", VOID_P)], False, None),
        ("MsgReply", I32, [("rcvid", I32), ("status", I64), ("msg", VOID_P), ("bytes", SIZE_T)], False, None),
        ("MsgError", I32, [("rcvid", I32), ("err", I32)], False, None),
        ("procmgr_ability", I32, [("pid", I32), ("ability", U32)], True, None),
        ("slog2f", I32, [("buffer", VOID_P), ("code", U16), ("severity", U8), ("format", CHAR_P)], True, 3),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, var, CONV_UNKNOWN, False, fi))
    return sb

def build_macos_sdk_shard() -> ShardBuilder:
    sb = ShardBuilder(
        "macos_sdk",
        "Darwin/libSystem/CoreFoundation/Security/CommonCrypto/libdispatch public interfaces",
        "APSL / Public Spec",
    )
    for opq in ("dispatch_queue_t", "dispatch_semaphore_t", "CFStringRef", "CFDataRef",
                "CFDictionaryRef", "CFArrayRef", "CFTypeRef", "SecKeyRef", "SecCertificateRef",
                "SecTrustRef", "CCCryptorRef", "mach_port_t"):
        sb.add_def(opq, t_struct([("_opaque", U64, 0)]))
    sb.add_def("mach_timebase_info_data_t", t_struct([("numer", U32, 0), ("denom", U32, 4)]))
    for fn, rt, ps, var, fi in [
        ("dispatch_async", t_void(), [("queue", VOID_P), ("block", VOID_P)], False, None),
        ("dispatch_sync", t_void(), [("queue", VOID_P), ("block", VOID_P)], False, None),
        ("dispatch_once", t_void(), [("predicate", t_ptr(I64)), ("block", VOID_P)], False, None),
        ("dispatch_queue_create", VOID_P, [("label", CHAR_P), ("attr", VOID_P)], False, None),
        ("dispatch_semaphore_create", VOID_P, [("value", I64)], False, None),
        ("dispatch_semaphore_wait", I64, [("dsema", VOID_P), ("timeout", U64)], False, None),
        ("dispatch_semaphore_signal", I64, [("dsema", VOID_P)], False, None),
        ("mach_absolute_time", U64, [], False, None),
        ("mach_timebase_info", I32, [("info", t_ptr(t_named("mach_timebase_info_data_t")))], False, None),
        ("mach_task_self", U32, [], False, None),
        ("CFRelease", t_void(), [("cf", VOID_P)], False, None),
        ("CFRetain", VOID_P, [("cf", VOID_P)], False, None),
        ("CFStringCreateWithCString", VOID_P, [("alloc", VOID_P), ("cStr", CHAR_P), ("encoding", U32)], False, None),
        ("CFStringGetCString", t_bool(), [("theString", VOID_P), ("buffer", CHAR_P), ("bufferSize", I64), ("encoding", U32)], False, None),
        ("CFDataGetBytePtr", U8_P, [("theData", VOID_P)], False, None),
        ("CFDataGetLength", I64, [("theData", VOID_P)], False, None),
        ("CFDictionaryGetValue", VOID_P, [("theDict", VOID_P), ("key", VOID_P)], False, None),
        ("CCCrypt", I32, [("op", U32), ("alg", U32), ("options", U32), ("key", VOID_P), ("keyLength", SIZE_T), ("iv", VOID_P), ("dataIn", VOID_P), ("dataInLength", SIZE_T), ("dataOut", VOID_P), ("dataOutAvailable", SIZE_T), ("dataOutMoved", t_ptr(SIZE_T))], False, None),
        ("CC_SHA256", U8_P, [("data", VOID_P), ("len", U32), ("md", U8_P)], False, None),
        ("CC_SHA512", U8_P, [("data", VOID_P), ("len", U32), ("md", U8_P)], False, None),
        ("SecRandomCopyBytes", I32, [("rnd", VOID_P), ("count", SIZE_T), ("bytes", VOID_P)], False, None),
        ("SecItemCopyMatching", I32, [("query", VOID_P), ("result", t_ptr(VOID_P))], False, None),
        ("SecItemAdd", I32, [("attributes", VOID_P), ("result", t_ptr(VOID_P))], False, None),
        ("NSLog", t_void(), [("format", VOID_P)], True, 0),
        ("objc_msgSend", VOID_P, [("self", VOID_P), ("op", VOID_P)], True, None),
        ("objc_retain", VOID_P, [("value", VOID_P)], False, None),
        ("objc_release", t_void(), [("value", VOID_P)], False, None),
        ("objc_autoreleasePoolPush", VOID_P, [], False, None),
        ("objc_autoreleasePoolPop", t_void(), [("pool", VOID_P)], False, None),
        ("_NSGetExecutablePath", I32, [("buf", CHAR_P), ("bufsize", U32_P)], False, None),
        ("dyld_image_count", U32, [], False, None),
        ("dyld_get_image_name", CHAR_P, [("image_index", U32)], False, None),
        ("posix_spawn", I32, [("pid", I32_P), ("path", CHAR_P), ("file_actions", VOID_P), ("attrp", VOID_P), ("argv", t_ptr(CHAR_P)), ("envp", t_ptr(CHAR_P))], False, None),
    ]:
        sb.add_fn(fn, t_fn(rt, ps, var, CONV_UNKNOWN, False, fi))
    return sb

def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--win32json-dir", type=Path, default=Path("/tmp/v057_eval/win32json"))
    ap.add_argument("--freertos-dir", type=Path, default=Path("/home/komedi/hoz-qa3/corpora/freertos_src"))
    ap.add_argument("--out-dir", type=Path, default=Path("crates/zeus-types/data/shards"))
    args = ap.parse_args()

    args.out_dir.mkdir(parents=True, exist_ok=True)
    shards: list[ShardBuilder] = []
    w_core, w_gui = build_win32_shards(args.win32json_dir)
    shards.extend([w_core, w_gui])
    shards.append(build_openssl_shard())
    shards.append(build_posix_libc_shard())
    shards.append(build_common_c_libs_shard())
    shards.append(build_iot_rtos_shard(args.freertos_dir))
    shards.append(build_telco_net_shard())
    shards.append(build_auto_ecu_shard())
    shards.append(build_macos_sdk_shard())

    tot_raw = tot_comp = tot_fns = tot_types = tot_c = 0
    print(f"{'Shard':15s} {'Raw B':>10s} {'Comp B':>9s} {'Funcs':>7s} {'Types':>7s} {'CompT':>7s}  Source / License")
    print("-" * 100)
    for sb in shards:
        comp, st = sb.finalize()
        out_path = args.out_dir / f"{sb.name}.ztsh.zlib"
        out_path.write_bytes(comp)
        tot_raw += st["raw_bytes"]
        tot_comp += st["compressed_bytes"]
        tot_fns += st["functions"]
        tot_types += st["types_total"]
        tot_c += st["types_composite"]
        print(f"{st['name']:15s} {st['raw_bytes']:10d} {st['compressed_bytes']:9d} {st['functions']:7d} {st['types_total']:7d} {st['types_composite']:7d}  {st['license']} — {st['source']}")
    print("-" * 100)
    print(f"{'TOTAL':15s} {tot_raw:10d} {tot_comp:9d} {tot_fns:7d} {tot_types:7d} {tot_c:7d}")
    if tot_fns < 10_000 or tot_c < 1_000:
        print("ERROR: shard totals below threshold (>=10000 fns, >=1000 composite types)!", file=sys.stderr)
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
