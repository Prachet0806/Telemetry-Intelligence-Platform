"""SQLite persistence for agent detection: findings, processed events, baselines.

Lives in the same database as run history (``AI_TELEMETRY_DB_PATH``, default
data/history.db). Everything from one detection run is written in a single
transaction, so a crash never leaves findings without their baseline update
or marks events processed whose findings were lost.
"""

from __future__ import annotations

import json
import os
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

_DB = Path(__file__).resolve().parents[1] / "data" / "history.db"

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_events_processed(
    event_id TEXT PRIMARY KEY, processed_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_findings(
    finding_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,
    agent_id TEXT NOT NULL, reason TEXT NOT NULL, blueprint_version TEXT,
    execution_ids TEXT NOT NULL, evidence_event_ids TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, detected_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_tool_definitions(
    server_id TEXT NOT NULL, tool TEXT NOT NULL, sha256 TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(server_id, tool));
CREATE TABLE IF NOT EXISTS agent_rate_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_bigrams(
    agent_id TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY(agent_id, a, b));
CREATE TABLE IF NOT EXISTS agent_executions(
    agent_id TEXT NOT NULL, execution_id TEXT NOT NULL, first_seen TEXT NOT NULL,
    PRIMARY KEY(agent_id, execution_id));
"""


def db_path(path: str | Path | None = None) -> Path:
    return Path(path) if path else Path(os.getenv("AI_TELEMETRY_DB_PATH", str(_DB)))


def _findings(conn: sqlite3.Connection, limit: int) -> list[dict]:
    cur = conn.execute("SELECT * FROM agent_findings ORDER BY last_seen DESC LIMIT ?", (limit,))
    cols = [d[0] for d in cur.description]
    out = []
    for row in cur.fetchall():
        d = dict(zip(cols, row))
        d["execution_ids"] = json.loads(d["execution_ids"])
        d["evidence_event_ids"] = json.loads(d["evidence_event_ids"])
        out.append(d)
    return out


def read_findings(path: str | Path | None = None, limit: int = 500) -> list[dict]:
    """Read-only access for the dashboard: never creates the database or its tables."""
    p = db_path(path)
    if not p.is_file():
        return []
    conn = sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
    try:
        return _findings(conn, limit)
    except sqlite3.OperationalError:  # detection has never run against this database
        return []
    finally:
        conn.close()


class DetectionStore:
    def __init__(self, path: str | Path | None = None):
        p = db_path(path)
        p.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(str(p), timeout=30.0)
        self.conn.execute("PRAGMA journal_mode=WAL;")
        self.conn.execute("PRAGMA busy_timeout=5000;")
        self.conn.executescript(_SCHEMA)

    def close(self) -> None:
        self.conn.close()

    # -- reads (baseline state before this run) ---------------------------------
    def unprocessed(self, event_ids: list[str]) -> set[str]:
        seen: set[str] = set()
        for i in range(0, len(event_ids), 500):
            chunk = event_ids[i : i + 500]
            q = "SELECT event_id FROM agent_events_processed WHERE event_id IN (%s)" % ",".join("?" * len(chunk))
            seen.update(r[0] for r in self.conn.execute(q, chunk))
        return set(event_ids) - seen

    def tool_hashes(self) -> dict[tuple[str, str], str]:
        return {(s, t): h for s, t, h in self.conn.execute("SELECT server_id, tool, sha256 FROM agent_tool_definitions")}

    def rate_history(self, agent_id: str, exclude_bucket: str, limit: int = 168) -> list[int]:
        rows = self.conn.execute(
            "SELECT calls FROM agent_rate_buckets WHERE agent_id=? AND bucket_start<>? "
            "ORDER BY bucket_start DESC LIMIT ?",
            (agent_id, exclude_bucket, limit),
        )
        return [r[0] for r in rows]

    def rate_count(self, agent_id: str, bucket: str) -> int:
        r = self.conn.execute(
            "SELECT calls FROM agent_rate_buckets WHERE agent_id=? AND bucket_start=?", (agent_id, bucket)
        ).fetchone()
        return r[0] if r else 0

    def bigrams(self, agent_id: str) -> set[tuple[str, str]]:
        return {(a, b) for a, b in self.conn.execute("SELECT a, b FROM agent_bigrams WHERE agent_id=?", (agent_id,))}

    def execution_count(self, agent_id: str) -> int:
        return self.conn.execute("SELECT COUNT(*) FROM agent_executions WHERE agent_id=?", (agent_id,)).fetchone()[0]

    def findings(self, limit: int = 500) -> list[dict]:
        return _findings(self.conn, limit)

    # -- one transaction per run -------------------------------------------------
    def commit_run(
        self,
        events: list[dict],
        findings: Iterable,
        *,
        rate_counts: Counter,
        bigrams: Counter,
        executions: set[tuple[str, str, str]],
        tool_hashes: dict[tuple[str, str], tuple[str, str]],
    ) -> None:
        now = datetime.now(timezone.utc).isoformat()
        with self.conn:  # one transaction: all of it or none of it
            for f in findings:
                self._upsert_finding(f, now)
            for (server, tool), (digest, seen_at) in tool_hashes.items():
                # First hash seen is the trusted one; a later change stays a finding, never auto-trusted.
                self.conn.execute(
                    "INSERT INTO agent_tool_definitions VALUES(?,?,?,?,?) "
                    "ON CONFLICT(server_id, tool) DO UPDATE SET last_seen=excluded.last_seen",
                    (server, tool, digest, seen_at, seen_at),
                )
            for (agent, bucket), n in rate_counts.items():
                self.conn.execute(
                    "INSERT INTO agent_rate_buckets VALUES(?,?,?) "
                    "ON CONFLICT(agent_id, bucket_start) DO UPDATE SET calls=calls+excluded.calls",
                    (agent, bucket, n),
                )
            for (agent, a, b), n in bigrams.items():
                self.conn.execute(
                    "INSERT INTO agent_bigrams VALUES(?,?,?,?) "
                    "ON CONFLICT(agent_id, a, b) DO UPDATE SET count=count+excluded.count",
                    (agent, a, b, n),
                )
            self.conn.executemany("INSERT OR IGNORE INTO agent_executions VALUES(?,?,?)", list(executions))
            self.conn.executemany(
                "INSERT OR IGNORE INTO agent_events_processed VALUES(?,?)", [(e["event_id"], now) for e in events]
            )

    def _upsert_finding(self, f, now: str) -> None:
        row = self.conn.execute(
            "SELECT execution_ids, evidence_event_ids, first_seen, last_seen FROM agent_findings WHERE finding_id=?",
            (f.finding_id,),
        ).fetchone()
        executions, evidence = list(f.execution_ids), list(f.evidence_event_ids)
        first, last = f.first_seen, f.last_seen
        if row:  # same finding seen again in a later run: merge, don't duplicate
            executions = sorted(set(json.loads(row[0])) | set(executions))
            evidence = list(dict.fromkeys(json.loads(row[1]) + evidence))
            first, last = min(row[2], first), max(row[3], last)
        self.conn.execute(
            "INSERT OR REPLACE INTO agent_findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (
                f.finding_id, f.rule_id, f.rule_version, f.title, f.severity, f.confidence,
                f.agent_id, f.reason, f.blueprint_version, json.dumps(executions),
                json.dumps(evidence), first, last, now,
            ),
        )
