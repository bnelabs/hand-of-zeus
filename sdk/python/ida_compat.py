#!/usr/bin/env python3
"""IDAPython compatibility shim for Hand of Zeus IPC plugins.

Provides `idc`, `idaapi`, `idautils`, `ida_bytes`, `ida_funcs`, `ida_name`,
`ida_segment`, `ida_xref`, `ida_ua`, and `ida_hexrays` backed by `zeus_plugin_sdk.ZeusPluginClient`.
"""

from __future__ import annotations

from dataclasses import dataclass
import struct
import sys
import types
from typing import Any, Iterator

from zeus_plugin_sdk import ZeusPluginClient

BADADDR = 0xFFFFFFFFFFFFFFFF
FUNCATTR_START = 0
FUNCATTR_END = 4
SEGPERM_EXEC = 1
SEGPERM_WRITE = 2
SEGPERM_READ = 4
fl_CF = 16
fl_CN = 17
fl_JF = 18
fl_JN = 19
dr_O = 1
dr_W = 2
dr_R = 3


def _to_int(ea: int | str | None) -> int:
    if ea is None:
        return BADADDR
    if isinstance(ea, int):
        return ea
    s = str(ea).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


@dataclass
class _FuncInfo:
    start_ea: int
    end_ea: int
    name: str


@dataclass
class _SegmentInfo:
    start_ea: int
    end_ea: int
    name: str
    perm: int


@dataclass
class _XrefInfo:
    frm: int
    to: int
    type: int
    iscode: bool


@dataclass
class _StringItem:
    ea: int
    length: int
    type: int
    _value: str

    def __str__(self) -> str:
        return self._value


@dataclass
class _PseudocodeLine:
    line: str


@dataclass
class cfunc_t:
    entry_ea: int
    signature: str
    lines: list[str]
    zir_before: int = 0
    zir_after: int = 0

    def __str__(self) -> str:
        header = f"// {self.signature}\n" if self.signature else ""
        return header + "\n".join(self.lines)

    def get_pseudocode(self) -> list[_PseudocodeLine]:
        return [_PseudocodeLine(line=ln) for ln in self.lines]


class _InfStructure:
    def __init__(self, info: dict[str, Any]) -> None:
        self.procname = str(info.get("architecture", "unknown"))
        self.filetype = str(info.get("format", "unknown"))
        self.is_64bit = lambda: int(info.get("bits", 64)) == 64
        self.is_be = lambda: str(info.get("endian", "little")) == "big"
        self.start_ip = _to_int(info.get("entry_u64"))


class IdaCompatBridge:
    """In-session stateful IDAPython API adapter."""

    def __init__(self, client: ZeusPluginClient) -> None:
        self.client = client
        self._info_cache: dict[str, Any] | None = None
        self._funcs_cache: list[_FuncInfo] | None = None
        self._segs_cache: list[_SegmentInfo] | None = None
        self._syms_cache: list[tuple[int, str]] | None = None
        self._cmt_cache: dict[int, str] = {}
        self._name_cache: dict[int, str] = {}
        self._disasm_cache: dict[int, list[dict[str, Any]]] = {}

    def _info(self) -> dict[str, Any]:
        if self._info_cache is None:
            self._info_cache = self.client.get_binary_info()
        return self._info_cache

    def _endian_prefix(self) -> str:
        return ">" if self._info().get("endian") == "big" else "<"

    def _funcs(self) -> list[_FuncInfo]:
        if self._funcs_cache is None:
            raw = self.client.list_functions(512)
            out: list[_FuncInfo] = []
            for f in raw:
                s = _to_int(f.get("start") or f.get("address"))
                e = _to_int(f.get("end"))
                out.append(_FuncInfo(s, e if e != BADADDR else s, str(f.get("name", ""))))
            self._funcs_cache = out
        return self._funcs_cache

    def _segs(self) -> list[_SegmentInfo]:
        if self._segs_cache is None:
            out: list[_SegmentInfo] = []
            for s in self.client.list_segments():
                va = _to_int(s.get("u64") or s.get("vaddr"))
                sz = int(s.get("size", 0))
                perm = SEGPERM_READ
                if s.get("writable"):
                    perm |= SEGPERM_WRITE
                if s.get("executable"):
                    perm |= SEGPERM_EXEC
                out.append(_SegmentInfo(va, va + sz, str(s.get("name", "")), perm))
            self._segs_cache = out
        return self._segs_cache

    def _syms(self) -> list[tuple[int, str]]:
        if self._syms_cache is None:
            out: list[tuple[int, str]] = []
            for s in self.client.list_all_symbols():
                ea = s.get("u64")
                if ea is not None:
                    out.append((int(ea), str(s.get("name", ""))))
            for f in self._funcs():
                out.append((f.start_ea, f.name))
            dedup: dict[int, str] = {}
            for ea, nm in out:
                if ea not in dedup or not dedup[ea]:
                    dedup[ea] = nm
            self._syms_cache = sorted(dedup.items())
        return self._syms_cache

    # --- Memory / Bytes ---
    def get_bytes(self, ea: int, size: int) -> bytes:
        return self.client.read_bytes(_to_int(ea), int(size))

    def get_wide_byte(self, ea: int) -> int:
        b = self.get_bytes(ea, 1)
        return b[0] if len(b) == 1 else 0

    def get_wide_word(self, ea: int) -> int:
        b = self.get_bytes(ea, 2)
        return struct.unpack(self._endian_prefix() + "H", b)[0] if len(b) == 2 else 0

    def get_wide_dword(self, ea: int) -> int:
        b = self.get_bytes(ea, 4)
        return struct.unpack(self._endian_prefix() + "I", b)[0] if len(b) == 4 else 0

    def get_qword(self, ea: int) -> int:
        b = self.get_bytes(ea, 8)
        return struct.unpack(self._endian_prefix() + "Q", b)[0] if len(b) == 8 else 0

    def get_strlit_contents(self, ea: int, length: int = -1, strtype: int = 0) -> bytes | None:
        _ = strtype
        n = int(length) if length and int(length) > 0 else 256
        raw = self.get_bytes(ea, n)
        if b"\x00" in raw:
            raw = raw.split(b"\x00", 1)[0]
        return raw if raw else None

    def patch_bytes(self, ea: int, data: bytes) -> bool:
        addr = _to_int(ea)
        off = self.client.vaddr_to_offset(addr)
        if off is None:
            raise RuntimeError(f"Cannot resolve file offset for address 0x{addr:X}")
        self.client.apply_patch(off, bytes(data), f"ida_compat.patch_bytes@0x{addr:X}")
        self._disasm_cache.clear()
        return True

    def patch_byte(self, ea: int, value: int) -> bool:
        return self.patch_bytes(ea, bytes([int(value) & 0xFF]))

    # --- Functions ---
    def get_func(self, ea: int) -> _FuncInfo | None:
        addr = _to_int(ea)
        for f in self._funcs():
            if f.start_ea <= addr < f.end_ea or addr == f.start_ea:
                return f
        return None

    def get_func_name(self, ea: int) -> str:
        f = self.get_func(ea)
        return self._name_cache.get(f.start_ea, f.name) if f else ""

    def get_func_attr(self, ea: int, attr: int) -> int:
        f = self.get_func(ea)
        if not f:
            return BADADDR
        if attr == FUNCATTR_START:
            return f.start_ea
        if attr == FUNCATTR_END:
            return f.end_ea
        return BADADDR

    def add_func(self, start: int, end: int = BADADDR) -> bool:
        _ = (start, end)
        return True

    def Functions(self, start: int = 0, end: int = BADADDR) -> list[int]:
        s = _to_int(start)
        e = _to_int(end)
        return [f.start_ea for f in self._funcs() if f.start_ea >= s and f.start_ea < e]

    def _func_insns(self, ea: int) -> list[dict[str, Any]]:
        f = self.get_func(ea)
        key = f.start_ea if f else _to_int(ea)
        if key not in self._disasm_cache:
            insns = self.client.read_disasm(key, 256)
            if f and f.end_ea > f.start_ea:
                insns = [i for i in insns if f.start_ea <= _to_int(i.get("address")) < f.end_ea]
            self._disasm_cache[key] = insns
        return self._disasm_cache[key]

    def FuncItems(self, ea: int) -> list[int]:
        return [_to_int(i.get("address")) for i in self._func_insns(ea)]

    def Chunks(self, ea: int) -> list[tuple[int, int]]:
        f = self.get_func(ea)
        return [(f.start_ea, f.end_ea)] if f else []

    # --- Segments ---
    def Segments(self) -> list[int]:
        return [s.start_ea for s in self._segs()]

    def getseg(self, ea: int) -> _SegmentInfo | None:
        addr = _to_int(ea)
        for s in self._segs():
            if s.start_ea <= addr < s.end_ea:
                return s
        return None

    def get_segm_by_name(self, name: str) -> _SegmentInfo | None:
        for s in self._segs():
            if s.name == name:
                return s
        return None

    def get_segm_name(self, seg: _SegmentInfo | int | None) -> str:
        if isinstance(seg, _SegmentInfo):
            return seg.name
        if seg is None:
            return ""
        found = self.getseg(seg)
        return found.name if found else ""

    def SegStart(self, ea: int) -> int:
        s = self.getseg(ea)
        return s.start_ea if s else BADADDR

    def SegEnd(self, ea: int) -> int:
        s = self.getseg(ea)
        return s.end_ea if s else BADADDR

    def SegName(self, ea: int) -> str:
        return self.get_segm_name(ea)

    def get_segm_qty(self) -> int:
        return len(self._segs())

    def getnseg(self, idx: int) -> _SegmentInfo | None:
        segs = self._segs()
        i = int(idx)
        return segs[i] if 0 <= i < len(segs) else None

    def get_func_off_str(self, ea: int) -> str:
        addr = _to_int(ea)
        f = self.get_func(addr)
        if not f:
            return f"0x{addr:X}"
        nm = self._name_cache.get(f.start_ea, f.name) or f"sub_{f.start_ea:X}"
        off = addr - f.start_ea
        return f"{nm}+0x{off:X}" if off else nm

    def get_entry_qty(self) -> int:
        return 1 if self._info().get("entry_u64") is not None else 0

    def get_entry_ordinal(self, idx: int) -> int:
        return 0 if int(idx) == 0 and self.get_entry_qty() > 0 else BADADDR

    def get_entry(self, ordinal: int) -> int:
        if int(ordinal) == 0 and self.get_entry_qty() > 0:
            return _to_int(self._info().get("entry_u64"))
        return BADADDR

    def decompile(self, ea: int) -> cfunc_t:
        f = self.get_func(ea)
        target = f.start_ea if f else _to_int(ea)
        ssa = self.client.read_ssa(target)
        raw_lines = ssa.get("lines") or []
        lines = [
            ("  " * int(ln.get("indent", 0))) + str(ln.get("text", ""))
            for ln in raw_lines
        ]
        return cfunc_t(
            entry_ea=_to_int(ssa.get("address") or target),
            signature=str(ssa.get("signature", "")),
            lines=lines,
            zir_before=int(ssa.get("zir_before", 0)),
            zir_after=int(ssa.get("zir_after", 0)),
        )

    # --- Names & Comments ---
    def Names(self) -> list[tuple[int, str]]:
        return list(self._syms())

    def get_name(self, ea: int, flags: int = 0) -> str:
        _ = flags
        addr = _to_int(ea)
        if addr in self._name_cache:
            return self._name_cache[addr]
        for sym_ea, nm in self._syms():
            if sym_ea == addr:
                return nm
        return ""

    def get_name_ea_simple(self, name: str) -> int:
        for ea, nm in self._name_cache.items():
            if nm == name:
                return ea
        res = self.client.lookup_symbol(name)
        if res is not None:
            return int(res)
        for sym_ea, nm in self._syms():
            if nm == name:
                return sym_ea
        return BADADDR

    def set_name(self, ea: int, name: str, flags: int = 0) -> bool:
        _ = flags
        addr = _to_int(ea)
        self._name_cache[addr] = str(name)
        self.client.rename_symbol(addr, str(name))
        return True

    def set_cmt(self, ea: int, comment: str, repeatable: int = 0) -> bool:
        _ = repeatable
        addr = _to_int(ea)
        self._cmt_cache[addr] = str(comment)
        self.client.add_comment(addr, str(comment))
        return True

    def get_cmt(self, ea: int, repeatable: int = 0) -> str:
        _ = repeatable
        addr = _to_int(ea)
        if addr in self._cmt_cache:
            return self._cmt_cache[addr]
        c = self.client.get_comment(addr)
        return c if c is not None else ""

    # --- Xrefs ---
    def XrefsTo(self, ea: int, flags: int = 0) -> list[_XrefInfo]:
        _ = flags
        addr = _to_int(ea)
        xr = self.client.list_xrefs(addr)
        out: list[_XrefInfo] = []
        for r in xr.get("to", []):
            kind = str(r.get("kind", "Call"))
            is_code = kind in ("Call", "Branch")
            xtype = fl_CN if kind == "Call" else (fl_JN if kind == "Branch" else dr_R)
            out.append(_XrefInfo(_to_int(r.get("from_u64")), _to_int(r.get("to_u64")), xtype, is_code))
        return out

    def XrefsFrom(self, ea: int, flags: int = 0) -> list[_XrefInfo]:
        _ = flags
        addr = _to_int(ea)
        xr = self.client.list_xrefs(addr)
        out: list[_XrefInfo] = []
        for r in xr.get("from", []):
            kind = str(r.get("kind", "Call"))
            is_code = kind in ("Call", "Branch")
            xtype = fl_CF if kind == "Call" else (fl_JF if kind == "Branch" else dr_O)
            out.append(_XrefInfo(_to_int(r.get("from_u64")), _to_int(r.get("to_u64")), xtype, is_code))
        return out

    def CodeRefsTo(self, ea: int, flow: int = 1) -> list[int]:
        _ = flow
        return [x.frm for x in self.XrefsTo(ea) if x.iscode]

    def DataRefsTo(self, ea: int) -> list[int]:
        return [x.frm for x in self.XrefsTo(ea) if not x.iscode]

    def CodeRefsFrom(self, ea: int, flow: int = 1) -> list[int]:
        _ = flow
        return [x.to for x in self.XrefsFrom(ea) if x.iscode]

    def DataRefsFrom(self, ea: int) -> list[int]:
        return [x.to for x in self.XrefsFrom(ea) if not x.iscode]

    # --- Strings & Disassembly ---
    def Strings(self) -> list[_StringItem]:
        return [
            _StringItem(
                ea=_to_int(s.get("u64") or s.get("address")),
                length=int(s.get("length", len(str(s.get("value", ""))))),
                type=0,
                _value=str(s.get("value", "")),
            )
            for s in self.client.list_all_strings()
        ]

    def Heads(self, start: int = 0, end: int = BADADDR) -> list[int]:
        s = _to_int(start)
        e = _to_int(end)
        insns = self.client.read_disasm(s, 256)
        return [_to_int(i.get("address")) for i in insns if s <= _to_int(i.get("address")) < e]

    def NextHead(self, ea: int, maxea: int = BADADDR) -> int:
        addr = _to_int(ea)
        heads = self.Heads(addr, maxea)
        for h in heads:
            if h > addr:
                return h
        return BADADDR

    def PrevHead(self, ea: int, minea: int = 0) -> int:
        addr = _to_int(ea)
        f = self.get_func(addr)
        start = f.start_ea if f else max(_to_int(minea), addr - 64)
        heads = self.Heads(start, addr)
        return heads[-1] if heads else BADADDR

    def _insn_at(self, ea: int) -> dict[str, Any] | None:
        addr = _to_int(ea)
        for ins in self.client.read_disasm(addr, 4):
            if _to_int(ins.get("address")) == addr:
                return ins
        return None

    def GetDisasm(self, ea: int) -> str:
        ins = self._insn_at(ea)
        if not ins:
            return ""
        mnem = str(ins.get("mnemonic", ""))
        ops = str(ins.get("operands", "")).strip()
        return f"{mnem} {ops}".strip()

    def generate_disasm_line(self, ea: int, flags: int = 0) -> str:
        _ = flags
        return self.GetDisasm(ea)

    def print_insn_mnem(self, ea: int) -> str:
        ins = self._insn_at(ea)
        return str(ins.get("mnemonic", "")) if ins else ""

    def print_operand(self, ea: int, n: int) -> str:
        ins = self._insn_at(ea)
        if not ins:
            return ""
        ops = [p.strip() for p in str(ins.get("operands", "")).split(",") if p.strip()]
        return ops[n] if 0 <= n < len(ops) else ""

    def get_screen_ea(self) -> int:
        ep = self._info().get("entry_u64")
        if ep is not None:
            return int(ep)
        funcs = self._funcs()
        return funcs[0].start_ea if funcs else 0

    def get_inf_structure(self) -> _InfStructure:
        return _InfStructure(self._info())

    def get_root_filename(self) -> str:
        return str(self._info().get("title", "binary"))

    def get_imagebase(self) -> int:
        ib = self._info().get("image_base_u64")
        return int(ib) if ib is not None else 0


def install_modules(client: ZeusPluginClient) -> IdaCompatBridge:
    """Populate `idc`, `idaapi`, `idautils`, `ida_bytes`, `ida_funcs`,
    `ida_name`, `ida_segment`, `ida_xref`, `ida_ua`, and `ida_hexrays` in `sys.modules`."""
    bridge = IdaCompatBridge(client)

    common = {
        "BADADDR": BADADDR,
        "FUNCATTR_START": FUNCATTR_START,
        "FUNCATTR_END": FUNCATTR_END,
        "SEGPERM_EXEC": SEGPERM_EXEC,
        "SEGPERM_WRITE": SEGPERM_WRITE,
        "SEGPERM_READ": SEGPERM_READ,
        "fl_CF": fl_CF,
        "fl_CN": fl_CN,
        "fl_JF": fl_JF,
        "fl_JN": fl_JN,
        "dr_O": dr_O,
        "dr_W": dr_W,
        "dr_R": dr_R,
    }
    exports = [
        "get_bytes",
        "get_wide_byte",
        "get_wide_word",
        "get_wide_dword",
        "get_qword",
        "get_strlit_contents",
        "patch_bytes",
        "patch_byte",
        "get_func",
        "get_func_name",
        "get_func_attr",
        "add_func",
        "Functions",
        "FuncItems",
        "Chunks",
        "Segments",
        "getseg",
        "get_segm_by_name",
        "get_segm_name",
        "SegStart",
        "SegEnd",
        "SegName",
        "get_segm_qty",
        "getnseg",
        "get_func_off_str",
        "get_entry_qty",
        "get_entry_ordinal",
        "get_entry",
        "Names",
        "get_name",
        "get_name_ea_simple",
        "set_name",
        "set_cmt",
        "get_cmt",
        "XrefsTo",
        "XrefsFrom",
        "CodeRefsTo",
        "DataRefsTo",
        "CodeRefsFrom",
        "DataRefsFrom",
        "Strings",
        "Heads",
        "NextHead",
        "PrevHead",
        "GetDisasm",
        "generate_disasm_line",
        "print_insn_mnem",
        "print_operand",
        "get_screen_ea",
        "get_inf_structure",
        "get_root_filename",
        "get_imagebase",
    ]
    mod_names = [
        "idc",
        "idaapi",
        "idautils",
        "ida_bytes",
        "ida_funcs",
        "ida_name",
        "ida_segment",
        "ida_xref",
        "ida_ua",
    ]
    for mname in mod_names:
        mod = types.ModuleType(mname)
        for k, v in common.items():
            setattr(mod, k, v)
        for fn in exports:
            setattr(mod, fn, getattr(bridge, fn))
        sys.modules[mname] = mod

    hexrays = types.ModuleType("ida_hexrays")
    hexrays.BADADDR = BADADDR
    hexrays.cfunc_t = cfunc_t
    hexrays.HexraysError = RuntimeError
    hexrays.init_hexrays_plugin = lambda: True
    hexrays.decompile = bridge.decompile
    sys.modules["ida_hexrays"] = hexrays
    return bridge
