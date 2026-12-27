"""Minimal JSON-RPC stdio MCP client helper for CI smoke verification."""

from contextlib import contextmanager
import json
import subprocess


class McpToolError(RuntimeError):
    pass


@contextmanager
def mcp(command):
    with subprocess.Popen(
        command,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        text=True,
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
            if "structuredContent" in result:
                return result["structuredContent"]
            return json.loads(result["content"][0]["text"])

        try:
            server = request(
                "initialize",
                {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "zeus-ci-smoke", "version": "1"},
                },
            )["serverInfo"]
            send({"method": "notifications/initialized", "params": {}})
            yield call, server
        finally:
            process.stdin.close()
