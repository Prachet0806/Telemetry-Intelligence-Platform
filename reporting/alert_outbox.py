"""Durable, retryable webhook delivery queue keyed by immutable run ID."""

from __future__ import annotations

import json
from contextlib import closing, contextmanager
from datetime import datetime, timedelta, timezone

from reporting.db import connect
from reporting.notifications import (
    _load_alert_config,
    send_severity_alert,
    should_alert,
)

_MAX_ATTEMPTS = 5
_SCHEMA = """
CREATE TABLE IF NOT EXISTS alert_outbox(
    run_id TEXT PRIMARY KEY, brief_json TEXT NOT NULL, status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, last_error TEXT);
"""


@contextmanager
def _connection(db_path=None):
    with closing(connect(db_path, _SCHEMA)) as conn, conn:
        yield conn


def enqueue_alert(
    run_id: str, brief: dict, db_path=None, *, cfg: dict | None = None
) -> bool:
    """Queue an eligible alert once. Returns whether a new row was created."""
    if cfg is None:
        cfg = _load_alert_config()
    if not should_alert(str(brief.get("Severity", "Low")), cfg):
        return False
    now = datetime.now(timezone.utc).isoformat()
    with _connection(db_path) as conn:
        cur = conn.execute(
            "INSERT INTO alert_outbox"
            " (run_id,brief_json,status,attempts,created_at,updated_at,last_error)"
            " VALUES(?,?,'pending',0,?,?,NULL) ON CONFLICT DO NOTHING",
            (run_id, json.dumps(brief, default=str), now, now),
        )
        return cur.rowcount == 1


def dispatch_pending(db_path=None, limit: int = 50) -> dict[str, int]:
    """Claim and dispatch pending alerts; stale claims become retryable."""
    cutoff = (datetime.now(timezone.utc) - timedelta(minutes=10)).isoformat()
    counts = {"sent": 0, "failed": 0, "skipped": 0}
    cfg = _load_alert_config()
    if not should_alert("Critical", cfg):
        return counts
    with _connection(db_path) as conn:
        conn.execute(
            "UPDATE alert_outbox SET status='exhausted' WHERE attempts >= ? "
            "AND (status='failed' OR (status='sending' AND updated_at < ?))",
            (_MAX_ATTEMPTS, cutoff),
        )
        rows = conn.execute(
            "SELECT run_id,brief_json,attempts FROM alert_outbox "
            "WHERE (status IN ('pending','failed') OR (status='sending' AND updated_at < ?)) "
            "AND attempts < ? ORDER BY created_at LIMIT ?",
            (cutoff, _MAX_ATTEMPTS, max(1, min(int(limit), 500))),
        ).fetchall()
    for run_id, raw_brief, attempts in rows:
        now = datetime.now(timezone.utc).isoformat()
        with _connection(db_path) as conn:
            cur = conn.execute(
                "UPDATE alert_outbox SET status='sending',attempts=attempts+1,updated_at=?,last_error=NULL "
                "WHERE run_id=? AND attempts=? AND attempts < ? "
                "AND (status IN ('pending','failed') OR (status='sending' AND updated_at < ?))",
                (now, run_id, attempts, _MAX_ATTEMPTS, cutoff),
            )
            if cur.rowcount != 1:
                continue
        try:
            brief = json.loads(raw_brief)
            ok = send_severity_alert(brief, idempotency_key=run_id)
            status = "sent" if ok else "failed"
            error = None if ok else "delivery attempt did not succeed"
        except Exception as exc:
            status, error = "failed", f"{type(exc).__name__}: {exc}"[:500]
        final_status = (
            "exhausted"
            if status == "failed" and attempts + 1 >= _MAX_ATTEMPTS
            else status
        )
        with _connection(db_path) as conn:
            cur = conn.execute(
                "UPDATE alert_outbox SET status=?,updated_at=?,last_error=? "
                "WHERE run_id=? AND status='sending' AND attempts=?",
                (
                    final_status,
                    datetime.now(timezone.utc).isoformat(),
                    error,
                    run_id,
                    attempts + 1,
                ),
            )
        if cur.rowcount == 1:
            counts[status] += 1
    return counts
