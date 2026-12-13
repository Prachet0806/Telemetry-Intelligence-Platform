# ingestion/mcp_proxy.py
"""
Observe-only stdio proxy between an MCP client (the agent) and one MCP server.

    python -m ingestion.mcp_proxy --server-id customer-db [--agent-id support-agent-01]
        [--log data/agent_events] -- python demo/mcp_servers/customer_db.py

Every byte is relayed unchanged in both directions. Alongside, the proxy parses
the newline-delimited JSON-RPC stream and appends agent-1.0 events:

- ``tools/list`` responses  -> ``mcp.tools.listed`` with a hash per tool
- ``tools/call`` round trip -> ``agent.tool.invoked`` with outcome, duration and
  argument/result hashes (never the payloads)

It never blocks, rewrites or delays traffic beyond the relay itself; if
observation fails, relaying continues. Enforcement belongs elsewhere.

Agent identity comes only from the operator: ``--agent-id`` or ``TIP_AGENT_ID``
(required). The name the client reports about itself (``clientInfo.name``) is
untrusted and kept separately as ``actor.client_name``. Execution identity: a call's
``params._meta.executionId`` when the client sends one, else the proxy session.
"""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import threading
import time
import uuid
from typing import IO, Any, Callable

from ingestion.agent_events import DEFAULT_EVENTS_PATH, EventLog, make_event, now_iso, sha256_json


def tool_fingerprint(tool: dict) -> str:
    """Hash of what the model sees for a tool; any change here is definition drift."""
    return sha256_json(
        {
            "name": tool.get("name"),
            "description": tool.get("description"),
            "inputSchema": tool.get("inputSchema"),
        }
    )


class Observer:
    """Turns JSON-RPC messages into agent events. Holds no stream handles."""

    def __init__(
        self, log: EventLog, server_id: str, agent_id: str, clock: Callable[[], str] = now_iso
    ):
        if not agent_id:
            raise ValueError("agent_id is required: identity must come from configuration, not the client")
        self.log = log
        self.clock = clock  # event_time source; the scenario harness passes a simulated clock
        self.server_id = server_id
        self.agent_id = agent_id
        self.session_id = str(uuid.uuid4())
        self.server_name: str | None = None
        self.client_name: str | None = None  # self-reported by the client: untrusted
        self._pending: dict[Any, dict] = {}  # request id -> call context
        self._lock = threading.Lock()

    # -- helpers ---------------------------------------------------------------
    def _emit(self, event_type: str, *, event_time: str, execution_id: str, **body) -> None:
        event = make_event(
            event_type,
            event_time=event_time,
            agent_id=self.agent_id,
            server_id=self.server_id,
            session_id=self.session_id,
            execution_id=execution_id,
            **body,
        )
        if self.client_name:
            event["actor"]["client_name"] = self.client_name[:256]
        self.log.append(event)

    @staticmethod
    def _messages(line: bytes) -> list[dict]:
        try:
            msg = json.loads(line)
        except (ValueError, UnicodeDecodeError):
            return []
        msgs = msg if isinstance(msg, list) else [msg]
        return [m for m in msgs if isinstance(m, dict)]

    # -- client -> server ------------------------------------------------------
    def client_line(self, line: bytes) -> None:
        for msg in self._messages(line):
            method, params, rid = msg.get("method"), msg.get("params") or {}, msg.get("id")
            if not isinstance(params, dict):
                params = {}
            if method == "initialize":
                info = params.get("clientInfo") or {}
                name = info.get("name") if isinstance(info, dict) else None
                self.client_name = name if isinstance(name, str) else None
            if rid is None or method not in ("tools/list", "tools/call"):
                continue
            meta = params.get("_meta") or {}
            execution_id = meta.get("executionId") if isinstance(meta, dict) else None
            with self._lock:
                self._pending[rid] = {
                    "method": method,
                    "tool_name": params.get("name"),
                    "arguments_sha256": sha256_json(params.get("arguments") or {}),
                    "execution_id": str(execution_id or self.session_id),
                    "event_time": self.clock(),
                    "started": time.perf_counter(),
                }

    # -- server -> client ------------------------------------------------------
    def server_line(self, line: bytes) -> None:
        for msg in self._messages(line):
            if "method" in msg:  # server-initiated request/notification, not a response
                continue
            result = msg.get("result")
            if isinstance(result, dict) and isinstance(result.get("serverInfo"), dict):
                self.server_name = result["serverInfo"].get("name")
            with self._lock:
                call = self._pending.pop(msg.get("id"), None)
            if call is None:
                continue
            if call["method"] == "tools/list":
                self._record_list(call, result)
            else:
                self._record_call(call, msg)

    def _record_list(self, call: dict, result: Any) -> None:
        tools = result.get("tools") if isinstance(result, dict) else None
        if not isinstance(tools, list):
            return
        self._emit(
            "mcp.tools.listed",
            event_time=call["event_time"],
            execution_id=call["execution_id"],
            resource={"server_id": self.server_id, "server_name": self.server_name},
            tools={
                t["name"]: tool_fingerprint(t)
                for t in tools
                if isinstance(t, dict) and isinstance(t.get("name"), str)
            },
        )

    def _record_call(self, call: dict, msg: dict | None) -> None:
        duration = None
        error_code = None
        result_hash = None
        if msg is None:
            status = "no_response"
        elif "error" in msg:
            status = "rpc_error"
            err = msg.get("error")
            error_code = err.get("code") if isinstance(err, dict) else None
        else:
            result = msg.get("result")
            status = "tool_error" if isinstance(result, dict) and result.get("isError") else "success"
            result_hash = sha256_json(result)
        if msg is not None:
            duration = round((time.perf_counter() - call["started"]) * 1000, 2)
        self._emit(
            "agent.tool.invoked",
            event_time=call["event_time"],
            execution_id=call["execution_id"],
            resource={
                "server_id": self.server_id,
                "server_name": self.server_name,
                "tool_name": call["tool_name"] or "<missing>",
            },
            outcome={"status": status, "duration_ms": duration, "error_code": error_code},
            evidence={"arguments_sha256": call["arguments_sha256"], "result_sha256": result_hash},
        )

    def close(self) -> None:
        """Record calls the server never answered (crash, kill, client hang-up)."""
        with self._lock:
            pending, self._pending = self._pending, {}
        for call in pending.values():
            if call["method"] == "tools/call":
                self._safe(self._record_call, call, None)

    def _safe(self, fn, *args) -> None:
        try:
            fn(*args)
        except Exception as exc:  # observation must never break the relay
            print(f"[tip-mcp-proxy] observe error: {type(exc).__name__}: {exc}", file=sys.stderr)


def _pump(src: IO[bytes], dst: IO[bytes], observe, on_eof) -> None:
    try:
        for line in iter(src.readline, b""):
            try:
                dst.write(line)
                dst.flush()
            except (BrokenPipeError, OSError, ValueError):
                break
            observe(line)
    finally:
        on_eof()


def run_proxy(cmd: list[str], observer: Observer, stdin: IO[bytes], stdout: IO[bytes]) -> int:
    child = subprocess.Popen(cmd, stdin=subprocess.PIPE, stdout=subprocess.PIPE, bufsize=0)

    def close_child_stdin():
        try:
            child.stdin.close()
        except OSError:
            pass

    upstream = threading.Thread(
        target=_pump,
        args=(stdin, child.stdin, lambda b: observer._safe(observer.client_line, b), close_child_stdin),
        daemon=True,
    )
    upstream.start()
    _pump(child.stdout, stdout, lambda b: observer._safe(observer.server_line, b), lambda: None)
    code = child.wait()
    observer.close()
    return code


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        print("usage: python -m ingestion.mcp_proxy [options] -- <server command>", file=sys.stderr)
        return 2
    split = argv.index("--")
    own, cmd = argv[:split], argv[split + 1 :]
    p = argparse.ArgumentParser(prog="tip-mcp-proxy")
    p.add_argument("--server-id", required=True, help="Stable identifier for the wrapped server")
    p.add_argument("--agent-id", default=os.getenv("TIP_AGENT_ID"),
                   help="Required (or TIP_AGENT_ID): the agent this proxy is deployed for")
    p.add_argument("--log", default=os.getenv("TIP_AGENT_EVENTS", str(DEFAULT_EVENTS_PATH)))
    args = p.parse_args(own)
    if not cmd:
        p.error("missing server command after --")
    if not args.agent_id:
        p.error("--agent-id (or TIP_AGENT_ID) is required; the client's self-reported name is not trusted")
    observer = Observer(EventLog(args.log), server_id=args.server_id, agent_id=args.agent_id)
    return run_proxy(cmd, observer, sys.stdin.buffer, sys.stdout.buffer)


if __name__ == "__main__":
    sys.exit(main())
