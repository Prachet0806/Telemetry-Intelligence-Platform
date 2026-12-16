# reporting/history_store.py
"""Trend / history tracking (#11): SQLite persistence for per-run briefs."""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from reporting.db import connect, connect_readonly, rows_as_dicts

_SCHEMA = """
CREATE TABLE IF NOT EXISTS runs(
    run_id TEXT PRIMARY KEY, timestamp TEXT, severity TEXT,
    exposure REAL, anomaly_rate REAL, high_risk_pct REAL,
    total_events INTEGER, brief_json TEXT);
CREATE TABLE IF NOT EXISTS watermark(
    source TEXT PRIMARY KEY, last_event_time TEXT);
CREATE TABLE IF NOT EXISTS source_events(
    source TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT,
    first_seen_at TEXT NOT NULL, PRIMARY KEY(source,event_id));
CREATE TABLE IF NOT EXISTS source_rejects(
    source TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT, reason TEXT NOT NULL,
    first_seen_at TEXT NOT NULL, PRIMARY KEY(source,event_id));
CREATE TABLE IF NOT EXISTS run_lease(
    name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at TEXT NOT NULL);
"""
_UNHELD = "1970-01-01T00:00:00+00:00"


def acquire_lease(name: str, holder: str, ttl_seconds: float, db_path=None) -> bool:
    """Take the named lease unless another holder has it and it has not expired.

    One UPDATE decides, and SQLite serialises writers, so two processes racing for
    it cannot both win. A crashed holder's lease frees itself after ``ttl_seconds``.
    """
    now = datetime.now(timezone.utc)
    expires = (now + timedelta(seconds=ttl_seconds)).isoformat()
    with _conn(db_path) as c:
        c.execute(
            "INSERT INTO run_lease VALUES(?,?,?) ON CONFLICT DO NOTHING",
            (name, "", _UNHELD),
        )
        cur = c.execute(
            "UPDATE run_lease SET holder=?, expires_at=? WHERE name=? AND (expires_at < ? OR holder=?)",
            (holder, expires, name, now.isoformat(), holder),
        )
        return cur.rowcount == 1


def release_lease(name: str, holder: str, db_path=None) -> None:
    with _conn(db_path) as c:
        c.execute(
            "UPDATE run_lease SET expires_at=? WHERE name=? AND holder=?",
            (_UNHELD, name, holder),
        )


def lease_expiry(name: str, db_path=None) -> str | None:
    c = _read_conn(db_path)
    if c is None:
        return None
    try:
        r = c.execute(
            "SELECT expires_at FROM run_lease WHERE name=?", (name,)
        ).fetchone()
        return r[0] if r else None
    except sqlite3.OperationalError:
        return None
    finally:
        c.close()


def _conn(db_path: Path | str | None = None):
    return connect(db_path, _SCHEMA)


_read_conn = connect_readonly


def record_run(run_id: str, brief: dict, signals: dict, db_path=None) -> None:
    now = datetime.now(timezone.utc).isoformat()
    raw = signals
    with _conn(db_path) as c:
        c.execute(
            "INSERT INTO runs VALUES(?,?,?,?,?,?,?,?) ON CONFLICT(run_id) DO UPDATE SET "
            "timestamp=excluded.timestamp, severity=excluded.severity, exposure=excluded.exposure, "
            "anomaly_rate=excluded.anomaly_rate, high_risk_pct=excluded.high_risk_pct, "
            "total_events=excluded.total_events, brief_json=excluded.brief_json",
            (
                run_id,
                brief.get("Generated At", now),
                brief.get("Severity", "Low"),
                float(brief.get("Estimated Financial Exposure Raw", 0.0) or 0.0),
                float(raw.get("anomaly_rate", 0.0) or 0.0),
                float(raw.get("high_risk_percentage", 0.0) or 0.0),
                int(raw.get("total_events", 0) or 0),
                json.dumps(brief, default=str),
            ),
        )


def list_runs(limit: int = 50, db_path=None) -> list[dict]:
    c = _read_conn(db_path)
    if c is None:
        return []
    try:
        return rows_as_dicts(
            c.execute(
                "SELECT run_id,timestamp,severity,exposure,anomaly_rate,high_risk_pct,total_events"
                " FROM runs ORDER BY timestamp DESC LIMIT ?",
                (limit,),
            )
        )
    except sqlite3.OperationalError:
        return []
    finally:
        c.close()


def get_brief(run_id: str, db_path=None) -> dict | None:
    c = _read_conn(db_path)
    if c is None:
        return None
    try:
        r = c.execute(
            "SELECT brief_json FROM runs WHERE run_id=?", (run_id,)
        ).fetchone()
        return json.loads(r[0]) if r else None
    except sqlite3.OperationalError:
        return None
    finally:
        c.close()


class StateStoreError(RuntimeError):
    """The checkpoint store could not be read. Never to be mistaken for "no state yet"."""


def _missing_table(exc: Exception) -> bool:
    msg = str(exc).lower()
    return "no such table" in msg or "does not exist" in msg  # SQLite / PostgreSQL


def get_watermark(source: str = "cloudwatch", db_path=None) -> str | None:
    """The stored watermark, or None when there is none yet (no database, table or row).

    Any other read failure raises StateStoreError: treating a locked or broken database
    as "no watermark" would silently fall back to the lookback window.
    """
    c = _read_conn(db_path)
    if c is None:
        return None
    try:
        r = c.execute(
            "SELECT last_event_time FROM watermark WHERE source=?", (source,)
        ).fetchone()
        return r[0] if r else None
    except sqlite3.OperationalError as exc:
        if _missing_table(exc):
            return None
        raise StateStoreError(f"watermark unreadable: {exc}") from exc
    finally:
        c.close()


# Monotonic: the watermark only moves forward. Values are normalised to ISO-8601 UTC
# first, so comparing them as text is comparing them in time, on SQLite and PostgreSQL.
_WATERMARK_UPSERT = (
    "INSERT INTO watermark(source,last_event_time) VALUES(?,?) "
    "ON CONFLICT(source) DO UPDATE SET last_event_time="
    "CASE WHEN excluded.last_event_time > watermark.last_event_time "
    "THEN excluded.last_event_time ELSE watermark.last_event_time END"
)


def _utc_iso(value: str) -> str:
    t = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    return (
        (t if t.tzinfo else t.replace(tzinfo=timezone.utc))
        .astimezone(timezone.utc)
        .isoformat()
    )


def set_watermark(source: str, last_event_time: str, db_path=None) -> None:
    with _conn(db_path) as c:
        c.execute(_WATERMARK_UPSERT, (source, _utc_iso(last_event_time)))


def processed_event_ids(source: str, event_ids: list[str], db_path=None) -> set[str]:
    """Return known accepted source IDs in bounded SQL batches."""
    return _source_ids(source, event_ids, "source_events", db_path)


def rejected_event_ids(source: str, event_ids: list[str], db_path=None) -> set[str]:
    """Return IDs already recorded as rejected."""
    return _source_ids(source, event_ids, "source_rejects", db_path)


def _source_ids(source: str, event_ids: list[str], table: str, db_path) -> set[str]:
    if not event_ids:
        return set()
    found: set[str] = set()
    c = _read_conn(db_path)
    if c is None:
        return set()
    try:
        for start in range(0, len(event_ids), 900):
            batch = event_ids[start : start + 900]
            marks = ",".join("?" for _ in batch)
            rows = c.execute(
                # SQL identifiers here are code constants; every value is a bound parameter.
                f"SELECT event_id FROM {table} WHERE source=? AND event_id IN ({marks})",  # nosec B608
                [source, *batch],
            ).fetchall()
            found.update(row[0] for row in rows)
    except sqlite3.OperationalError as exc:
        if _missing_table(exc):
            return set()  # nothing processed yet
        raise StateStoreError(f"processed event ids unreadable: {exc}") from exc
    finally:
        c.close()
    return found


def storage_status(db_path=None) -> str:
    """Read-only storage readiness check; never creates the database."""
    c = _read_conn(db_path)
    if c is None:
        return "missing"
    try:
        c.execute("SELECT 1 FROM runs LIMIT 1")
        return "ok"
    except sqlite3.OperationalError:
        return "unavailable"
    finally:
        c.close()


def commit_ingestion_checkpoint(
    source: str,
    events: list[dict],
    last_event_time: str | None,
    db_path=None,
    rejected=(),
) -> None:
    """Persist processed IDs, rejected IDs (with why) and the monotonic watermark together.

    ``rejected``: (event_id, event_time, reason) for source records that were processed
    but not accepted, so "processed and rejected" is never confused with "not processed".
    """
    now = datetime.now(timezone.utc).isoformat()
    records = [
        (source, str(event["event_id"]), str(event.get("timestamp", "")), now)
        for event in events
        if event.get("event_id")
    ]
    with _conn(db_path) as c:
        c.executemany(
            "INSERT INTO source_events(source,event_id,event_time,first_seen_at) "
            "VALUES(?,?,?,?) ON CONFLICT DO NOTHING",
            records,
        )
        c.executemany(
            "INSERT INTO source_rejects(source,event_id,event_time,reason,first_seen_at) "
            "VALUES(?,?,?,?,?) ON CONFLICT DO NOTHING",
            [(source, str(i), t, r, now) for i, t, r in rejected if i],
        )
        if last_event_time:
            c.execute(_WATERMARK_UPSERT, (source, _utc_iso(last_event_time)))
