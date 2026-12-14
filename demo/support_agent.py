"""Scripted customer-support agent: generates normal MCP traffic through tip-mcp-proxy.

    python demo/support_agent.py --executions 25 [--log data/agent_events]

Each execution is one support case: look up the customer, check their tickets and
usually open a new one. Every call carries ``_meta.executionId`` so TIP can rebuild
the execution chain across both servers.

shortcut: deterministic script, not an LLM. It gives a reproducible normal corpus;
a real agent (Claude Code, an Agent SDK script) can use the same proxies - see README.
"""

from __future__ import annotations

import argparse
import json
import random
import subprocess
import sys
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from ingestion.agent_events import DEFAULT_EVENTS_PATH  # noqa: E402

SERVERS = {
    "customer-db": ROOT / "demo" / "mcp_servers" / "customer_db.py",
    "ticketing": ROOT / "demo" / "mcp_servers" / "ticketing.py",
}


def trace_id_for(execution_id: str) -> str:
    """The agent's W3C trace id for an execution (one trace per support case)."""
    import hashlib

    return hashlib.sha256(execution_id.encode()).hexdigest()[:32]


class McpClient:
    """Tiny line-delimited JSON-RPC client over a subprocess."""

    def __init__(self, cmd: list[str], env: dict | None = None):
        self.proc = subprocess.Popen(
            cmd,
            cwd=ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            env=env,
        )
        self._next_id = 0

    def _send(self, msg: dict) -> None:
        self.proc.stdin.write(json.dumps({"jsonrpc": "2.0", **msg}) + "\n")
        self.proc.stdin.flush()

    def request(self, method: str, params: dict | None = None) -> dict:
        self._next_id += 1
        self._send({"id": self._next_id, "method": method, "params": params or {}})
        line = self.proc.stdout.readline()
        if not line:
            raise RuntimeError(f"server closed the stream during {method}")
        reply = json.loads(line)
        if "error" in reply:
            raise RuntimeError(f"{method} failed: {reply['error']}")
        return reply["result"]

    def initialize(self, client_name: str) -> dict:
        result = self.request(
            "initialize",
            {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": client_name, "version": "1"},
            },
        )
        self._send({"method": "notifications/initialized"})
        return result

    def call(self, tool: str, arguments: dict, execution_id: str) -> dict:
        meta = {
            "executionId": execution_id,
            "traceparent": f"00-{trace_id_for(execution_id)}-{uuid.uuid4().hex[:16]}-01",
        }
        return self.request(
            "tools/call", {"name": tool, "arguments": arguments, "_meta": meta}
        )

    def close(self) -> int:
        self.proc.stdin.close()
        return self.proc.wait(timeout=10)


def proxied(
    server_id: str,
    agent_id: str,
    log: str,
    env: dict | None = None,
    host_session: str | None = None,
) -> McpClient:
    """The launcher (this script, standing in for an agent host) sets the host session."""
    return McpClient(
        [
            sys.executable,
            "-m",
            "ingestion.mcp_proxy",
            "--server-id",
            server_id,
            "--agent-id",
            agent_id,
            "--log",
            log,
            *(["--host-session", host_session] if host_session else []),
            "--",
            sys.executable,
            str(SERVERS[server_id]),
        ],
        env=env,
    )


def run(
    executions: int, log: str, agent_id: str = "support-agent-01", seed: int = 7
) -> int:
    rng = random.Random(seed)
    host = (
        f"host-{uuid.uuid4().hex[:12]}"  # one agent-host session spanning both proxies
    )
    db, tickets = (
        proxied("customer-db", agent_id, log, host_session=host),
        proxied("ticketing", agent_id, log, host_session=host),
    )
    calls = 0
    try:
        for client in (db, tickets):
            client.initialize(agent_id)
            client.request("tools/list")
        for _ in range(executions):
            ex = f"exec-{uuid.uuid4().hex[:12]}"
            if rng.random() < 0.2:
                db.call(
                    "search_customers",
                    {"query": rng.choice(["pro", "enterprise", "Customer 1"])},
                    ex,
                )
                calls += 1
            # ~5% of cases mistype the id: a normal, harmless tool error
            cid = "C999" if rng.random() < 0.05 else f"C{rng.randint(1, 50):03d}"
            db.call("get_customer", {"customer_id": cid}, ex)
            tickets.call("list_tickets", {"customer_id": cid}, ex)
            calls += 2
            if rng.random() < 0.7:
                tickets.call(
                    "create_ticket",
                    {
                        "customer_id": cid,
                        "summary": rng.choice(
                            [
                                "Cannot log in",
                                "Billing question",
                                "Feature request",
                                "Export is slow",
                            ]
                        ),
                    },
                    ex,
                )
                calls += 1
    finally:
        db.close()
        tickets.close()
    return calls


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    p.add_argument("--executions", type=int, default=25)
    p.add_argument("--log", default=str(DEFAULT_EVENTS_PATH))
    p.add_argument("--agent-id", default="support-agent-01")
    p.add_argument("--seed", type=int, default=7)
    args = p.parse_args(argv)
    calls = run(args.executions, args.log, args.agent_id, args.seed)
    print(f"[demo] {args.executions} executions, {calls} tool calls -> {args.log}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
