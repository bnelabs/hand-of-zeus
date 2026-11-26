"""Collect a first batch of decompilations through the HoZ MCP entry point."""

import argparse
from contextlib import contextmanager
import json
from pathlib import Path
import subprocess
import time


class McpToolError(RuntimeError):
    pass


@contextmanager
def mcp(command):
    with subprocess.Popen(
        command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    ) as process:
        next_id = 0

        def send(message):
            process.stdin.write(json.dumps({"jsonrpc": "2.0", **message}) + "\n")
            process.stdin.flush()

        def request(method, params):
            nonlocal next_id
            next_id += 1
            send({"id": next_id, "method": method, "params": params})
            for line in process.stdout:
                message = json.loads(line)
                if message.get("id") != next_id:
                    continue
                if "error" in message:
                    raise RuntimeError(message["error"])
                return message["result"]
            raise RuntimeError("MCP server closed its connection before responding")

        def call(name, arguments):
            result = request("tools/call", {"name": name, "arguments": arguments})
            if result.get("isError"):
                raise McpToolError(result["content"])
            return json.loads(result["content"][0]["text"])

        try:
            server = request("initialize", {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "hoz-m10-benchmark", "version": "1"},
            })["serverInfo"]
            send({"method": "notifications/initialized", "params": {}})
            yield call, server
        finally:
            process.stdin.close()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("functions", nargs="+")
    parser.add_argument("--project", action="store_true")
    parser.add_argument("--header", type=Path)
    args = parser.parse_args()
    target = ["--project", str(args.binary)] if args.project else [str(args.binary)]
    start = time.perf_counter()
    with mcp([args.zeus.resolve(), "--mcp", *target]) as (call, _):
        opened = time.perf_counter() - start
        if args.header:
            call("zeus_types", {"action": "load", "header": args.header.read_text()})
        start = time.perf_counter()
        results = [
            call("zeus_decompile_ssa", {
                "location": name,
                "hir_page": {"limit": 64},
                "expression_page": {"limit": 64},
                "exception_page": {"limit": 64},
            })
            for name in args.functions
        ]
        print(json.dumps({
            "initialize_seconds": opened,
            "decompile_seconds": time.perf_counter() - start,
            "results": results,
        }, indent=2))


if __name__ == "__main__":
    main()
