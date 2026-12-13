"""Minimal MCP stdio server (tools only) for TIP demos. No SDK dependency.

shortcut: implements initialize, tools/list and tools/call only; use the
official MCP SDK if the demos need resources, prompts or HTTP transport.
"""

from __future__ import annotations

import json
import sys
from typing import Callable

PROTOCOL_VERSION = "2025-06-18"


class Tool:
    def __init__(self, name: str, description: str, properties: dict, required: list[str], fn: Callable):
        self.name, self.description, self.fn = name, description, fn
        self.input_schema = {"type": "object", "properties": properties, "required": required}

    def spec(self) -> dict:
        return {"name": self.name, "description": self.description, "inputSchema": self.input_schema}


def _text(value, is_error: bool = False) -> dict:
    return {"content": [{"type": "text", "text": json.dumps(value)}], "isError": is_error}


def serve(name: str, version: str, tools: list[Tool]) -> None:
    by_name = {t.name: t for t in tools}
    for line in sys.stdin:
        try:
            msg = json.loads(line)
        except ValueError:
            continue
        method, rid, params = msg.get("method"), msg.get("id"), msg.get("params") or {}
        if rid is None:  # notification (e.g. notifications/initialized)
            continue
        if method == "initialize":
            reply = {"result": {
                "protocolVersion": PROTOCOL_VERSION,
                "capabilities": {"tools": {}},
                "serverInfo": {"name": name, "version": version},
            }}
        elif method == "tools/list":
            reply = {"result": {"tools": [t.spec() for t in tools]}}
        elif method == "tools/call":
            tool = by_name.get(params.get("name"))
            if tool is None:
                reply = {"error": {"code": -32602, "message": f"unknown tool {params.get('name')!r}"}}
            else:
                try:
                    reply = {"result": _text(tool.fn(**(params.get("arguments") or {})))}
                except (KeyError, TypeError, ValueError) as exc:
                    reply = {"result": _text({"error": str(exc)}, is_error=True)}
        elif method == "ping":
            reply = {"result": {}}
        else:
            reply = {"error": {"code": -32601, "message": f"method not found: {method}"}}
        sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": rid, **reply}) + "\n")
        sys.stdout.flush()
