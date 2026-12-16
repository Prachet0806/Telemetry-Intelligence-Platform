"""SQLite persistence for agent detection: findings, processed events, baselines.

Lives in the same database as run history (``AI_TELEMETRY_DB_PATH``, default
data/history.db). Everything from one detection run is written in a single
transaction, so a crash never leaves findings without their baseline update
or marks events processed whose findings were lost.
"""

from __future__ import annotations

import json
import sqlite3
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable

from detection.blueprints import parse_time
from detection.detectors import MAX_EVIDENCE
from reporting.db import connect, connect_readonly

_SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_verified_events(
    log_path TEXT NOT NULL, event_id TEXT NOT NULL, agent_id TEXT NOT NULL, event_time TEXT NOT NULL,
    event_type TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(log_path, event_id));
CREATE INDEX IF NOT EXISTS agent_verified_events_by_agent
    ON agent_verified_events(log_path, agent_id, event_time, event_id);
CREATE INDEX IF NOT EXISTS agent_verified_events_by_time
    ON agent_verified_events(log_path, event_time, event_id);
CREATE TABLE IF NOT EXISTS agent_log_checkpoints(
    file_path TEXT PRIMARY KEY, identity TEXT NOT NULL, event_count INTEGER NOT NULL,
    rejected_count INTEGER NOT NULL, checked_at TEXT NOT NULL,
    line_count INTEGER NOT NULL, chain_head TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_integrity_incidents(
    incident_id TEXT PRIMARY KEY, log_path TEXT NOT NULL, problem TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_detection_mutex(id INTEGER PRIMARY KEY);
INSERT INTO agent_detection_mutex VALUES(1) ON CONFLICT DO NOTHING;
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
CREATE TABLE IF NOT EXISTS agent_read_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_bulk_record_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_bulk_call_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_finding_evidence_counts(
    finding_id TEXT PRIMARY KEY, evaluated_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS agent_exec_state(
    agent_id TEXT NOT NULL, scope TEXT NOT NULL, execution_id TEXT NOT NULL,
    last_tool TEXT NOT NULL, last_time TEXT NOT NULL, reads TEXT NOT NULL,
    PRIMARY KEY(agent_id, scope, execution_id));
CREATE TABLE IF NOT EXISTS agent_failure_state(
    event_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_time TEXT NOT NULL,
    server_id TEXT NOT NULL, tool TEXT NOT NULL, scope TEXT NOT NULL, execution_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_baseline_meta(
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_baseline_audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_at TEXT NOT NULL, baseline_version TEXT NOT NULL,
    bucket_minutes TEXT NOT NULL, events_learned INTEGER NOT NULL, events_excluded INTEGER NOT NULL,
    exclusions TEXT NOT NULL, note TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_bigrams(
    agent_id TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY(agent_id, a, b));
CREATE TABLE IF NOT EXISTS agent_executions(
    agent_id TEXT NOT NULL, execution_id TEXT NOT NULL, first_seen TEXT NOT NULL,
    PRIMARY KEY(agent_id, execution_id));
"""


def _findings(
    conn: sqlite3.Connection, limit: int, agent_id: str | None = None
) -> list[dict]:
    where, args = ("WHERE agent_id=? ", [agent_id]) if agent_id else ("", [])
    # SQL identifiers here are code constants; every value is a bound parameter.
    sql = f"SELECT * FROM agent_findings {where}ORDER BY last_seen DESC LIMIT ?"  # nosec B608
    cur = conn.execute(sql, (*args, limit))
    cols = [d[0] for d in cur.description]
    out = []
    for row in cur.fetchall():
        d = dict(zip(cols, row))
        d["execution_ids"] = json.loads(d["execution_ids"])
        d["evidence_event_ids"] = json.loads(d["evidence_event_ids"])
        out.append(d)
    return out


def read_findings(
    path: str | Path | None = None, limit: int = 500, agent_id: str | None = None
) -> list[dict]:
    """Read-only access for the dashboard: never creates the database or its tables."""
    conn = connect_readonly(path)
    if conn is None:
        return []
    try:
        return _findings(conn, limit, agent_id)
    except sqlite3.OperationalError:  # detection has never run against this database
        return []
    finally:
        conn.close()


def event_page(
    log_path,
    *,
    start: str,
    end: str,
    agent: str | None = None,
    event_type: str | None = None,
    page: int = 0,
    size: int = 250,
    db=None,
) -> list[dict]:
    """Read one bounded page from the verified event index."""
    where = ["log_path=?", "event_time>=?", "event_time<?"]
    args = [str(Path(log_path).resolve()), start, end]
    if agent:
        where.append("agent_id=?")
        args.append(agent)
    if event_type:
        where.append("event_type=?")
        args.append(event_type)
    size = min(max(size, 1), 1000)
    return _query_events(
        f"SELECT payload FROM agent_verified_events WHERE {' AND '.join(where)} "  # nosec B608
        "ORDER BY event_time DESC,event_id DESC LIMIT ? OFFSET ?",
        (*args, size, max(0, page) * size),
        db,
    )


def integrity_incidents(log_path, db=None) -> list[dict]:
    conn = connect_readonly(db)
    if conn is None:
        return []
    try:
        cursor = conn.execute(
            "SELECT problem,first_seen,last_seen FROM agent_integrity_incidents "
            "WHERE log_path=? ORDER BY last_seen DESC LIMIT 20",
            (str(Path(log_path).resolve()),),
        )
        return [
            dict(zip(("problem", "first_seen", "last_seen"), row)) for row in cursor
        ]
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()


def evidence_events(log_path, ids: list[str], db=None) -> list[dict]:
    if not ids:
        return []
    marks = ",".join("?" for _ in ids)
    return _query_events(
        f"SELECT payload FROM agent_verified_events WHERE log_path=? AND event_id IN ({marks})",  # nosec B608
        (str(Path(log_path).resolve()), *ids),
        db,
    )


def _query_events(sql: str, args: tuple, db=None) -> list[dict]:
    conn = connect_readonly(db)
    if conn is None:
        return []
    try:
        return [json.loads(row[0]) for row in conn.execute(sql, args)]
    except sqlite3.OperationalError:
        return []
    finally:
        conn.close()


class DetectionStore:
    def __init__(self, path: str | Path | None = None):
        self.conn = connect(path, _SCHEMA)

    def close(self) -> None:
        self.conn.close()

    def lock_run(self) -> None:
        """Serialize the read-modify-write cycle for shared baselines."""
        self.conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")

    # -- reads (baseline state before this run) ---------------------------------
    def unprocessed(self, event_ids: list[str]) -> set[str]:
        seen: set[str] = set()
        for i in range(0, len(event_ids), 500):
            chunk = event_ids[i : i + 500]
            # SQL identifiers here are code constants; every value is a bound parameter.
            marks = ",".join("?" * len(chunk))
            q = f"SELECT event_id FROM agent_events_processed WHERE event_id IN ({marks})"  # nosec B608
            seen.update(r[0] for r in self.conn.execute(q, chunk))
        return set(event_ids) - seen

    def unindexed(self, log_path: str, event_ids: list[str]) -> set[str]:
        if not event_ids:
            return set()
        marks = ",".join("?" for _ in event_ids)
        seen = self.conn.execute(
            f"SELECT event_id FROM agent_verified_events WHERE log_path=? AND event_id IN ({marks})",  # nosec B608
            (log_path, *event_ids),
        )
        return set(event_ids).difference(row[0] for row in seen)

    def log_checkpoint(self, path: str) -> tuple | None:
        return self.conn.execute(
            "SELECT identity,event_count,rejected_count,checked_at,line_count,chain_head FROM agent_log_checkpoints WHERE file_path=?",
            (path,),
        ).fetchone()

    def tool_hashes(self) -> dict[tuple[str, str], str]:
        return {
            (s, t): h
            for s, t, h in self.conn.execute(
                "SELECT server_id, tool, sha256 FROM agent_tool_definitions"
            )
        }

    # metric -> (table, column): tool calls, and distinct sensitive records read
    _BUCKETS = {
        "calls": ("agent_rate_buckets", "calls"),
        "records": ("agent_read_buckets", "records"),
        "bulk_calls": ("agent_bulk_call_buckets", "calls"),
        "bulk_records": ("agent_bulk_record_buckets", "records"),
    }

    def bucket_history(
        self, metric: str, agent_id: str, exclude_bucket: str, limit: int = 24 * 7 * 8
    ):
        """(bucket_start, value) for the agent's past buckets, newest first (8 weeks of hours)."""
        table, col = self._BUCKETS[metric]
        if metric in {"bulk_records", "bulk_calls"}:
            return self.conn.execute(
                f"SELECT r.bucket_start, COALESCE(b.{col},0) FROM agent_rate_buckets r "  # nosec B608
                f"LEFT JOIN {table} b ON b.agent_id=r.agent_id AND b.bucket_start=r.bucket_start "
                "WHERE r.agent_id=? AND r.bucket_start<>? ORDER BY r.bucket_start DESC LIMIT ?",
                (agent_id, exclude_bucket, limit),
            ).fetchall()
        rows = self.conn.execute(
            # SQL identifiers here are code constants; every value is a bound parameter.
            f"SELECT bucket_start, {col} FROM {table} WHERE agent_id=? AND bucket_start<>? "  # nosec B608
            "ORDER BY bucket_start DESC LIMIT ?",
            (agent_id, exclude_bucket, limit),
        )
        return rows.fetchall()

    def bucket_value(self, metric: str, agent_id: str, bucket: str) -> int:
        table, col = self._BUCKETS[metric]
        r = self.conn.execute(
            # SQL identifiers here are code constants; every value is a bound parameter.
            f"SELECT {col} FROM {table} WHERE agent_id=? AND bucket_start=?",  # nosec B608
            (agent_id, bucket),
        ).fetchone()
        return r[0] if r else 0

    def calls_per_execution(self, agent_id: str) -> float:
        """Average tool calls per execution in this agent's learned history (1.0 when unknown)."""
        calls = self.conn.execute(
            "SELECT SUM(calls) FROM agent_rate_buckets WHERE agent_id=?", (agent_id,)
        ).fetchone()[0]
        execs = self.execution_count(agent_id)
        return max(1.0, (calls or 0) / execs) if execs else 1.0

    # -- correlation state carried between runs (event ids, times, tool names; never payloads)
    def exec_state(self, agent_id: str, scope: str, execution_id: str) -> dict | None:
        r = self.conn.execute(
            "SELECT last_tool, last_time, reads FROM agent_exec_state WHERE agent_id=? AND scope=? AND execution_id=?",
            (agent_id, scope, execution_id),
        ).fetchone()
        return (
            {"last_tool": r[0], "last_time": r[1], "reads": json.loads(r[2])}
            if r
            else None
        )

    def scope_reads(
        self, agent_id: str, scope: str, since: str
    ) -> list[tuple[str, dict]]:
        """(execution_id, read record) for earlier sensitive reads in this scope since ``since``."""
        rows = self.conn.execute(
            "SELECT execution_id, reads FROM agent_exec_state WHERE agent_id=? AND scope=? AND last_time>=?",
            (agent_id, scope, since),
        ).fetchall()
        return [
            (ex, r)
            for ex, reads in rows
            for r in json.loads(reads)
            if r["event_time"] >= since
        ]

    def recent_failures(self, agent_id: str, since: str) -> list[dict]:
        rows = self.conn.execute(
            "SELECT event_id, event_time, server_id, tool, scope, execution_id FROM agent_failure_state "
            "WHERE agent_id=? AND event_time>=? ORDER BY event_time",
            (agent_id, since),
        ).fetchall()
        return [
            dict(
                zip(
                    (
                        "event_id",
                        "event_time",
                        "server",
                        "tool",
                        "scope",
                        "execution_id",
                    ),
                    r,
                )
            )
            for r in rows
        ]

    # -- baseline governance -----------------------------------------------------------
    _BASELINE_TABLES = (
        "agent_rate_buckets",
        "agent_read_buckets",
        "agent_bulk_call_buckets",
        "agent_bulk_record_buckets",
        "agent_bigrams",
        "agent_executions",
    )

    def _meta(self, key: str) -> str | None:
        r = self.conn.execute(
            "SELECT value FROM agent_baseline_meta WHERE key=?", (key,)
        ).fetchone()
        return r[0] if r else None

    def baseline_version(self) -> str:
        return self._meta("baseline_version") or "1"

    def check_baseline_config(self, bucket_minutes: int) -> None:
        """Baselines count calls per bucket; buckets of another width are not comparable."""
        stored = self._meta("bucket_minutes")
        if stored is None:
            self.conn.execute(
                "INSERT INTO agent_baseline_meta VALUES('bucket_minutes', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (str(bucket_minutes),),
            )
        elif int(stored) != int(bucket_minutes):
            raise ValueError(
                f"call_rate.bucket_minutes changed from {stored} to {bucket_minutes}; existing "
                "baselines are in the old width. Rebuild them: python -m detection.run --reset-baselines"
            )

    def reset_baselines(self, reason: str) -> str:
        """Forget learned behaviour (volumes, sequences, warm-up counts); keep findings,
        incidents and trusted tool hashes. Returns the new baseline version."""
        now = datetime.now(timezone.utc).isoformat()
        with self.conn:
            self.lock_run()
            version = str(int(self.baseline_version()) + 1)
            for table in self._BASELINE_TABLES:
                # SQL identifiers here are code constants; every value is a bound parameter.
                self.conn.execute(f"DELETE FROM {table}")  # nosec B608
            self.conn.execute(
                "DELETE FROM agent_baseline_meta WHERE key='bucket_minutes'"
            )
            self.conn.execute(
                "INSERT INTO agent_baseline_meta VALUES('baseline_version', ?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (version,),
            )
            self.conn.execute(
                "INSERT INTO agent_baseline_audit(run_at, baseline_version, bucket_minutes, "
                "events_learned, events_excluded, exclusions, note) VALUES(?,?,?,?,?,?,?)",
                (now, version, "-", 0, 0, "{}", f"reset: {reason}"),
            )
        return version

    def baseline_audit(self, limit: int = 50) -> list[dict]:
        cur = self.conn.execute(
            "SELECT * FROM agent_baseline_audit ORDER BY id DESC LIMIT ?", (limit,)
        )
        cols = [d[0] for d in cur.description]
        return [
            dict(zip(cols, r), exclusions=json.loads(r[cols.index("exclusions")]))
            for r in cur.fetchall()
        ]

    def bigrams(self, agent_id: str) -> set[tuple[str, str]]:
        return {
            (a, b)
            for a, b in self.conn.execute(
                "SELECT a, b FROM agent_bigrams WHERE agent_id=?", (agent_id,)
            )
        }

    def execution_count(self, agent_id: str) -> int:
        return self.conn.execute(
            "SELECT COUNT(*) FROM agent_executions WHERE agent_id=?", (agent_id,)
        ).fetchone()[0]

    def findings(self, limit: int = 500) -> list[dict]:
        return _findings(self.conn, limit)

    # -- one transaction per run -------------------------------------------------
    def commit_run(
        self,
        events: list[dict],
        findings: Iterable,
        *,
        rate_counts: Counter,
        read_counts: Counter | None = None,
        bigrams: Counter,
        executions: set[tuple[str, str, str]],
        tool_hashes: dict[tuple[str, str], tuple[str, str]],
        state: dict | None = None,
        audit: dict | None = None,
        log_path: str | None = None,
        indexed_events: Iterable[dict] = (),
        log_checkpoints: Iterable[tuple] = (),
    ) -> None:
        """``state``: {"executions": [(agent, scope, ex, last_tool, last_time, reads_json)],
        "failures": [(event_id, agent, time, server, tool, scope, ex)], "expire_before": iso}."""
        state = state or {}
        now = datetime.now(timezone.utc).isoformat()
        with self.conn:  # one transaction: all of it or none of it
            if log_path is not None:
                self.conn.executemany(
                    "INSERT INTO agent_verified_events VALUES(?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                    [
                        (
                            log_path,
                            e["event_id"],
                            e["actor"]["id"],
                            parse_time(e["event_time"])
                            .astimezone(timezone.utc)
                            .isoformat(timespec="microseconds"),
                            e["event_type"],
                            json.dumps(e),
                        )
                        for e in indexed_events
                    ],
                )
                self.conn.executemany(
                    "INSERT INTO agent_log_checkpoints VALUES(?,?,?,?,?,?,?) ON CONFLICT(file_path) DO UPDATE SET "
                    "identity=excluded.identity,event_count=excluded.event_count,rejected_count=excluded.rejected_count,"
                    "checked_at=excluded.checked_at,line_count=excluded.line_count,chain_head=excluded.chain_head",
                    list(log_checkpoints),
                )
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
                    "ON CONFLICT(agent_id, bucket_start) DO UPDATE SET calls=agent_rate_buckets.calls+excluded.calls",
                    (agent, bucket, n),
                )
            for key, n in (read_counts or {}).items():
                metric, agent, bucket = key if len(key) == 3 else ("records", *key)
                table, col = self._BUCKETS[metric]
                self.conn.execute(
                    f"INSERT INTO {table} VALUES(?,?,?) "  # nosec B608
                    f"ON CONFLICT(agent_id, bucket_start) DO UPDATE SET {col}={table}.{col}+excluded.{col}",
                    (agent, bucket, n),
                )
            for (agent, a, b), n in bigrams.items():
                self.conn.execute(
                    "INSERT INTO agent_bigrams VALUES(?,?,?,?) "
                    "ON CONFLICT(agent_id, a, b) DO UPDATE SET count=agent_bigrams.count+excluded.count",
                    (agent, a, b, n),
                )
            self.conn.executemany(
                "INSERT INTO agent_executions VALUES(?,?,?) ON CONFLICT DO NOTHING",
                list(executions),
            )
            self.conn.executemany(
                "INSERT INTO agent_exec_state VALUES(?,?,?,?,?,?) ON CONFLICT(agent_id, scope, execution_id) "
                "DO UPDATE SET last_tool=excluded.last_tool, last_time=excluded.last_time, reads=excluded.reads",
                state.get("executions", []),
            )
            self.conn.executemany(
                "INSERT INTO agent_failure_state VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
                state.get("failures", []),
            )
            if (
                audit is not None
            ):  # what this run taught the baselines, and what it refused to learn
                self.conn.execute(
                    "INSERT INTO agent_baseline_audit(run_at, baseline_version, bucket_minutes, events_learned, "
                    "events_excluded, exclusions, note) VALUES(?,?,?,?,?,?,?)",
                    (
                        now,
                        self.baseline_version(),
                        str(audit["bucket_minutes"]),
                        audit["learned"],
                        audit["excluded"],
                        json.dumps(audit["exclusions"], sort_keys=True),
                        "run",
                    ),
                )
            if state.get("expire_before"):
                self.conn.execute(
                    "DELETE FROM agent_exec_state WHERE last_time < ?",
                    (state["expire_before"],),
                )
                self.conn.execute(
                    "DELETE FROM agent_failure_state WHERE event_time < ?",
                    (state["expire_before"],),
                )
            self.conn.executemany(
                "INSERT INTO agent_events_processed VALUES(?,?) ON CONFLICT DO NOTHING",
                [(e["event_id"], now) for e in events],
            )

    def _upsert_finding(self, f, now: str) -> None:
        self.conn.execute(
            "INSERT INTO agent_finding_evidence_counts VALUES(?,?) "
            "ON CONFLICT(finding_id) DO UPDATE SET evaluated_count=excluded.evaluated_count",
            (f.finding_id, f.total_evidence_count),
        )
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
            "INSERT INTO agent_findings VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?) ON CONFLICT(finding_id) DO UPDATE SET "
            "rule_id=excluded.rule_id, rule_version=excluded.rule_version, title=excluded.title, "
            "severity=excluded.severity, confidence=excluded.confidence, agent_id=excluded.agent_id, "
            "reason=excluded.reason, blueprint_version=excluded.blueprint_version, "
            "execution_ids=excluded.execution_ids, evidence_event_ids=excluded.evidence_event_ids, "
            "first_seen=excluded.first_seen, last_seen=excluded.last_seen, detected_at=excluded.detected_at",
            (
                f.finding_id,
                f.rule_id,
                f.rule_version,
                f.title,
                f.severity,
                f.confidence,
                f.agent_id,
                f.reason,
                f.blueprint_version,
                json.dumps(executions),
                json.dumps(evidence[:MAX_EVIDENCE]),
                first,
                last,
                now,
            ),
        )
