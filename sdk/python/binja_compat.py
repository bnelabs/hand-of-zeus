#!/usr/bin/env python3
"""Binary Ninja API compatibility shim (`BinaryView`, `Function`, `Segment`, etc.)
backed by `zeus_plugin_sdk.ZeusPluginClient`.
"""

from __future__ import annotations

from dataclasses import dataclass
from enum import Enum
import sys
import types
from typing import Any

from zeus_plugin_sdk import ZeusPluginClient


class SymbolType(Enum):
    FunctionSymbol = "FunctionSymbol"
    ImportAddressSymbol = "ImportAddressSymbol"
    ImportedFunctionSymbol = "ImportedFunctionSymbol"
    DataSymbol = "DataSymbol"


@dataclass
class Architecture:
    name: str
    address_size: int = 8


@dataclass
class Symbol:
    name: str
    short_name: str
    full_name: str
    address: int
    type: SymbolType = SymbolType.FunctionSymbol


@dataclass
class Segment:
    start: int
    end: int
    length: int
    readable: bool
    writable: bool
    executable: bool
    data_offset: int
    name: str = ""


@dataclass
class Section:
    name: str
    start: int
    end: int
    length: int
    semantics: str = ""


@dataclass
class StringReference:
    start: int
    length: int
    value: str
    type: str = "AsciiString"


@dataclass
class ReferenceSource:
    function: Function | None
    arch: Architecture
    address: int


@dataclass
class HighLevelILInstruction:
    address: int
    text: str
    indent: int = 0

    def __str__(self) -> str:
        return self.text


class HighLevelILFunction:
    """Binary Ninja `HighLevelILFunction` projection backed by `zeus/read_ssa`."""

    def __init__(
        self,
        source_function: Function,
        signature: str,
        instructions: list[HighLevelILInstruction],
        zir_before: int = 0,
        zir_after: int = 0,
    ) -> None:
        self.source_function = source_function
        self.signature = signature
        self.instructions = instructions
        self.zir_before = zir_before
        self.zir_after = zir_after

    def __iter__(self) -> Any:
        return iter(self.instructions)

    def __len__(self) -> int:
        return len(self.instructions)

    def __str__(self) -> str:
        lines = [f"{'  ' * ins.indent}{ins.text}" for ins in self.instructions]
        if self.signature:
            return f"// {self.signature}\n" + "\n".join(lines)
        return "\n".join(lines)


class Function:
    """Binary Ninja `Function` projection over a Zeus function."""

    def __init__(self, bv: BinaryView, start: int, end: int, name: str) -> None:
        self._bv = bv
        self.start = start
        self.end = end
        self.name = name
        self.symbol = Symbol(name=name, short_name=name, full_name=name, address=start)

    @property
    def total_bytes(self) -> int:
        return max(0, self.end - self.start)

    @property
    def instructions(self) -> list[tuple[list[str], int]]:
        raw = self._bv._client.read_disasm(self.start, 256)
        out: list[tuple[list[str], int]] = []
        for ins in raw:
            addr = _to_int(ins.get("address"))
            if self.end > self.start and not (self.start <= addr < self.end):
                continue
            mnem = str(ins.get("mnemonic", ""))
            ops = str(ins.get("operands", "")).strip()
            toks = [mnem] + ([ops] if ops else [])
            out.append((toks, addr))
        return out

    @property
    def callers(self) -> list[Function]:
        refs = self._bv.get_code_refs(self.start)
        seen: dict[int, Function] = {}
        for r in refs:
            if r.function is not None:
                seen[r.function.start] = r.function
        return list(seen.values())

    @property
    def hlil(self) -> HighLevelILFunction:
        ssa = self._bv._client.read_ssa(self.start)
        insns = [
            HighLevelILInstruction(
                address=_to_int(ln.get("address") or self.start),
                text=str(ln.get("text", "")),
                indent=int(ln.get("indent", 0)),
            )
            for ln in (ssa.get("lines") or [])
        ]
        return HighLevelILFunction(
            source_function=self,
            signature=str(ssa.get("signature", "")),
            instructions=insns,
            zir_before=int(ssa.get("zir_before", 0)),
            zir_after=int(ssa.get("zir_after", 0)),
        )

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._bv.set_comment_at(addr, comment)

    def get_comment_at(self, addr: int) -> str:
        return self._bv.get_comment_at(addr)


class _FileMetadata:
    def __init__(self, filename: str) -> None:
        self.filename = filename


class BinaryView:
    """Binary Ninja `BinaryView` wrapper backed by `ZeusPluginClient`."""

    def __init__(self, client: ZeusPluginClient) -> None:
        self._client = client
        self._info = client.get_binary_info()
        self.arch = Architecture(
            name=str(self._info.get("architecture", "unknown")),
            address_size=max(1, int(self._info.get("bits", 64)) // 8),
        )
        self.file = _FileMetadata(str(self._info.get("title", "binary")))
        self.entry_point = _to_int(self._info.get("entry_u64") or 0)
        self._comments: dict[int, str] = {}
        self._funcs_cache: list[Function] | None = None
        self._segs_cache: list[Segment] | None = None
        self._syms_cache: list[Symbol] | None = None
        self._strs_cache: list[StringReference] | None = None

    @property
    def functions(self) -> list[Function]:
        if self._funcs_cache is None:
            raw = self._client.list_functions(512)
            out: list[Function] = []
            for f in raw:
                s = _to_int(f.get("start") or f.get("address"))
                e = _to_int(f.get("end"))
                out.append(Function(self, s, max(s, e), str(f.get("name", ""))))
            self._funcs_cache = out
        return self._funcs_cache

    @property
    def segments(self) -> list[Segment]:
        if self._segs_cache is None:
            out: list[Segment] = []
            for s in self._client.list_segments():
                va = _to_int(s.get("u64") or s.get("vaddr"))
                sz = int(s.get("size", 0))
                out.append(
                    Segment(
                        start=va,
                        end=va + sz,
                        length=sz,
                        readable=bool(s.get("readable", True)),
                        writable=bool(s.get("writable", False)),
                        executable=bool(s.get("executable", False)),
                        data_offset=int(s.get("file_offset", 0)),
                        name=str(s.get("name", "")),
                    )
                )
            self._segs_cache = out
        return self._segs_cache

    @property
    def sections(self) -> dict[str, Section]:
        return {
            seg.name: Section(name=seg.name, start=seg.start, end=seg.end, length=seg.length)
            for seg in self.segments
        }

    @property
    def start(self) -> int:
        segs = self.segments
        return min((s.start for s in segs), default=0)

    @property
    def end(self) -> int:
        segs = self.segments
        return max((s.end for s in segs), default=0)

    @property
    def strings(self) -> list[StringReference]:
        if self._strs_cache is None:
            self._strs_cache = [
                StringReference(
                    start=_to_int(st.get("u64") or st.get("address")),
                    length=int(st.get("length", len(str(st.get("value", ""))))),
                    value=str(st.get("value", "")),
                    type=str(st.get("encoding", "AsciiString")),
                )
                for st in self._client.list_all_strings()
            ]
        return self._strs_cache

    @property
    def symbols(self) -> dict[str, list[Symbol]]:
        by_name: dict[str, list[Symbol]] = {}
        for sym in self.get_symbols():
            by_name.setdefault(sym.name, []).append(sym)
        return by_name

    def get_symbols(self) -> list[Symbol]:
        if self._syms_cache is None:
            out: list[Symbol] = []
            for s in self._client.list_all_symbols():
                ea = s.get("u64")
                if ea is None:
                    continue
                nm = str(s.get("name", ""))
                out.append(Symbol(name=nm, short_name=nm, full_name=nm, address=int(ea)))
            self._syms_cache = out
        return self._syms_cache

    def get_symbol_at(self, addr: int) -> Symbol | None:
        for s in self.get_symbols():
            if s.address == int(addr):
                return s
        return None

    def get_symbol_by_raw_name(self, name: str) -> Symbol | None:
        ea = self._client.lookup_symbol(name)
        if ea is not None:
            return Symbol(name=name, short_name=name, full_name=name, address=int(ea))
        for s in self.get_symbols():
            if s.name == name:
                return s
        return None

    def read(self, addr: int, length: int) -> bytes:
        return self._client.read_bytes(int(addr), int(length))

    def write(self, addr: int, data: bytes) -> int:
        ea = int(addr)
        payload = bytes(data)
        off = self._client.vaddr_to_offset(ea)
        if off is None:
            raise RuntimeError(f"Cannot resolve file offset for address 0x{ea:X}")
        self._client.apply_patch(off, payload, f"binja_compat.write@0x{ea:X}")
        return len(payload)

    def get_functions_by_name(self, name: str) -> list[Function]:
        return [f for f in self.functions if f.name == name]

    def get_strings(self, start: int = 0, length: int | None = None) -> list[StringReference]:
        end = (int(start) + int(length)) if length is not None else None
        out = []
        for s in self.strings:
            if s.start < int(start):
                continue
            if end is not None and s.start >= end:
                continue
            out.append(s)
        return out

    def get_function_at(self, addr: int) -> Function | None:
        for f in self.functions:
            if f.start == int(addr):
                return f
        return None

    def get_functions_containing(self, addr: int) -> list[Function]:
        return [f for f in self.functions if f.start <= int(addr) < f.end]

    def get_code_refs(self, addr: int) -> list[ReferenceSource]:
        xr = self._client.list_xrefs(int(addr))
        out: list[ReferenceSource] = []
        for r in xr.get("to", []):
            if str(r.get("kind", "Call")) in ("Call", "Branch"):
                frm = _to_int(r.get("from_u64"))
                containing = self.get_functions_containing(frm)
                out.append(
                    ReferenceSource(
                        function=containing[0] if containing else None,
                        arch=self.arch,
                        address=frm,
                    )
                )
        return out

    def get_data_refs(self, addr: int) -> list[int]:
        xr = self._client.list_xrefs(int(addr))
        return [
            _to_int(r.get("from_u64"))
            for r in xr.get("to", [])
            if str(r.get("kind", "")) == "Data"
        ]

    def get_disassembly(self, addr: int) -> str:
        for ins in self._client.read_disasm(int(addr), 2):
            if _to_int(ins.get("address")) == int(addr):
                m = str(ins.get("mnemonic", ""))
                o = str(ins.get("operands", "")).strip()
                return f"{m} {o}".strip()
        return ""

    def set_comment_at(self, addr: int, comment: str) -> None:
        self._comments[int(addr)] = str(comment)
        self._client.add_comment(int(addr), str(comment))

    def get_comment_at(self, addr: int) -> str:
        if int(addr) in self._comments:
            return self._comments[int(addr)]
        c = self._client.get_comment(int(addr))
        return c if c is not None else ""

    def define_user_symbol(self, sym: Symbol | str, addr: int | None = None) -> None:
        if isinstance(sym, Symbol):
            self._client.rename_symbol(sym.address, sym.name)
        elif addr is not None:
            self._client.rename_symbol(int(addr), str(sym))


def _to_int(v: Any) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def install_modules(client: ZeusPluginClient) -> BinaryView:
    """Create a `BinaryView` and register `binaryninja` in `sys.modules`."""
    bv = BinaryView(client)
    mod = types.ModuleType("binaryninja")
    mod.BinaryView = BinaryView
    mod.Function = Function
    mod.Segment = Segment
    mod.Section = Section
    mod.Symbol = Symbol
    mod.SymbolType = SymbolType
    mod.Architecture = Architecture
    mod.StringReference = StringReference
    mod.ReferenceSource = ReferenceSource
    mod.HighLevelILFunction = HighLevelILFunction
    mod.HighLevelILInstruction = HighLevelILInstruction
    mod.bv = bv
    sys.modules["binaryninja"] = mod
    return bv
