"""Print a server's tool hashes, with their descriptions, for pinning in a blueprint.

    python -m detection.pin_tools --server-id customer-db -- python demo/mcp_servers/customer_db.py

Read each description before pasting: pinning approves exactly this text, and a
description is instructions the agent will follow.
"""

from __future__ import annotations

import argparse
import json
import subprocess
import sys

from ingestion.mcp_proxy import tool_fingerprint


def list_tools(cmd: list[str], timeout: float = 30) -> list[dict]:
    msgs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "tip-pin-tools"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
    ]
    out = subprocess.run(
        cmd,
        input="".join(json.dumps(m) + "\n" for m in msgs),
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=timeout,
    ).stdout
    for line in out.splitlines():
        msg = json.loads(line)
        if msg.get("id") == 2:
            if "error" in msg:
                raise RuntimeError(f"tools/list failed: {msg['error']}")
            return msg["result"]["tools"]
    raise RuntimeError("server did not answer tools/list")


def render(server_id: str, tools: list[dict]) -> str:
    lines = ["tool_hashes:", f"  {server_id}:"]
    for t in sorted(tools, key=lambda t: t["name"]):
        lines.append(f"    # {t.get('description', '')!r}")
        lines.append(f"    {t['name']}: {tool_fingerprint(t)}")
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        print(__doc__.strip().splitlines()[2].strip(), file=sys.stderr)
        return 2
    i = argv.index("--")
    p = argparse.ArgumentParser(prog="pin_tools")
    p.add_argument("--server-id", required=True)
    args = p.parse_args(argv[:i])
    print(render(args.server_id, list_tools(argv[i + 1 :])))
    return 0


if __name__ == "__main__":
    sys.exit(main())
