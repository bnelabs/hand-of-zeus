#!/usr/bin/env python3
"""Zero-dependency Python 3 SDK for Hand of Zeus (HoZ) out-of-process JSON-RPC plugins."""

from __future__ import annotations

import json
import sys
from typing import Any, Callable


class ZeusPluginError(RuntimeError):
    """Raised when the Zeus plugin host rejects a JSON-RPC capability or request."""

    def __init__(self, code: int, message: str) -> None:
        super().__init__(f"JSON-RPC error {code}: {message}")
        self.code = code
        self.message = message


class ZeusPluginClient:
    """Line-delimited JSON-RPC 2.0 client communicating with HoZ over stdin/stdout."""

    def __init__(
        self,
        stdin: Any = None,
        stdout: Any = None,
    ) -> None:
        self._stdin = stdin or sys.stdin
        self._stdout = stdout or sys.stdout
        self._next_id = 100
        self.init_params: dict[str, Any] = {}

    def read_init(self) -> dict[str, Any]:
        """Read the initial `zeus/run` request from the host and return its params."""
        line = self._stdin.readline()
        if not line:
            raise ZeusPluginError(-32000, "EOF before initial zeus/run request")
        req = json.loads(line)
        self.init_params = req.get("params") or {}
        return self.init_params

    def call(self, method: str, params: dict[str, Any] | None = None) -> Any:
        """Invoke a capability-gated hostcall and return its `result` object."""
        self._next_id += 1
        req_id = self._next_id
        frame = {
            "jsonrpc": "2.0",
            "id": req_id,
            "method": method,
            "params": params or {},
        }
        self._stdout.write(json.dumps(frame) + "\n")
        self._stdout.flush()
        raw = self._stdin.readline()
        if not raw:
            raise ZeusPluginError(-32000, f"EOF waiting for reply to {method}")
        resp = json.loads(raw)
        if "error" in resp and resp["error"] is not None:
            err = resp["error"]
            raise ZeusPluginError(int(err.get("code", -32000)), str(err.get("message", "unknown")))
        return resp.get("result")

    def log(self, message: str) -> None:
        self.call("zeus/log", {"message": message})

    def read_bytes(self, address: int | str, size: int) -> bytes:
        res = self.call("zeus/read_bytes", {"address": address, "size": size})
        return bytes.fromhex(res.get("hex", ""))

    def lookup_symbol(self, name: str) -> int | None:
        res = self.call("zeus/lookup_symbol", {"name": name})
        return res.get("u64")

    def list_functions(self, limit: int = 128) -> list[dict[str, Any]]:
        return list(self.call("zeus/list_functions", {"limit": limit}).get("functions", []))

    def read_disasm(self, address: int | str, max_insns: int = 64) -> list[dict[str, Any]]:
        res = self.call("zeus/read_disasm", {"address": address, "max_insns": max_insns})
        return list(res.get("instructions", []))

    def read_ssa(self, address: int | str) -> dict[str, Any]:
        return dict(self.call("zeus/read_ssa", {"address": address}))

    def add_comment(self, address: int | str, comment: str) -> None:
        self.call("zeus/add_comment", {"address": address, "comment": comment})

    def rename_symbol(self, address: int | str, name: str) -> None:
        self.call("zeus/rename_symbol", {"address": address, "name": name})

    def define_types(self, c_header: str) -> None:
        self.call("zeus/define_types", {"c_header": c_header})

    def apply_patch(self, file_offset: int, data: bytes, description: str = "plugin patch") -> None:
        self.call(
            "zeus/apply_patch",
            {"file_offset": file_offset, "hex": data.hex(), "description": description},
        )

    def register_loader(self, loader_image: dict[str, Any]) -> None:
        self.call("zeus/register_loader", loader_image)

    def emit_deobf_rule(self, address: int | str, rule: dict[str, Any]) -> None:
        self.call("zeus/emit_deobf_rule", {"address": address, "rule": rule})

    def emit_ir_transform(self, transform: dict[str, Any]) -> None:
        self.call("zeus/emit_ir_transform", transform)

    def register_panel(self, title: str, widgets: list[dict[str, Any]], plugin: str = "") -> None:
        payload: dict[str, Any] = {"title": title, "widgets": widgets}
        if plugin:
            payload["plugin"] = plugin
        self.call("zeus/emit_ui_panel", payload)

    def finish(self, return_value: int = 0, ui_panel: dict[str, Any] | None = None) -> None:
        result: dict[str, Any] = {"return_value": int(return_value)}
        if ui_panel is not None:
            result["ui_panel"] = ui_panel
        self._stdout.write(json.dumps({"jsonrpc": "2.0", "id": 1, "result": result}) + "\n")
        self._stdout.flush()


def widget_metric(label: str, value: str) -> dict[str, Any]:
    return {"kind": "metric", "label": label, "value": value}


def widget_badge(label: str, tone: str = "info") -> dict[str, Any]:
    return {"kind": "badge", "label": label, "tone": tone}


def widget_markdown(text: str) -> dict[str, Any]:
    return {"kind": "markdown", "text": text}


def widget_address_link(label: str, address: int) -> dict[str, Any]:
    return {"kind": "address_link", "label": label, "address": int(address)}


def widget_action_button(
    label: str, action_id: str, payload: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "kind": "action_button",
        "label": label,
        "action_id": action_id,
        "payload": payload or {},
    }


def run_plugin(handler: Callable[[ZeusPluginClient, dict[str, Any]], int]) -> None:
    """Entrypoint wrapper: initializes `ZeusPluginClient`, invokes `handler`, emits final result."""
    client = ZeusPluginClient()
    params = client.read_init()
    rc = handler(client, params)
    client.finish(return_value=0 if rc is None else int(rc))
