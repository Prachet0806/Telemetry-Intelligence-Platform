"""Durable, retryable webhook delivery queue keyed by immutable run ID."""

from __future__ import annotations

import json
import logging
from contextlib import closing, contextmanager, nullcontext
from datetime import datetime, timedelta, timezone

from reporting.db import connect
from reporting.notifications import (
    _load_alert_config,
    send_severity_alert,
    should_alert,
)

logger = logging.getLogger(__name__)

# By age, not tries: several programs retry in each cycle, so a short outage would use up tries.
_GIVE_UP_AFTER = timedelta(days=7)


@contextmanager
def _connection(db_path=None):
    with closing(connect(db_path)) as conn, conn:
        yield conn


def enqueue_alert(
    run_id: str, brief: dict, db_path=None, *, cfg: dict | None = None, conn=None
) -> bool:
    """Queue an eligible alert once. Returns whether a new row was created.

    With ``conn`` the alert is part of the caller's transaction and is lost if that fails.
    """
    if cfg is None:
        cfg = _load_alert_config()
    if not should_alert(str(brief.get("Severity", "Low")), cfg):
        return False
    now = datetime.now(timezone.utc).isoformat()
    with nullcontext(conn) if conn else _connection(db_path) as c:
        cur = c.execute(
            "INSERT INTO alert_outbox"
            " (run_id,brief_json,status,attempts,created_at,updated_at,last_error)"
            " VALUES(?,?,'pending',0,?,?,NULL) ON CONFLICT DO NOTHING",
            (run_id, json.dumps(brief, default=str), now, now),
        )
        return cur.rowcount == 1


def dispatch_pending(db_path=None, limit: int = 50) -> dict[str, int]:
    """Claim and dispatch pending alerts; stale claims become retryable.

    Oldest first, so an escalation never arrives before the alert it follows.
    shortcut: tries every waiting alert, up to half a minute each if the webhook hangs; stop
    early once queues grow past a few dozen.
    """
    started = datetime.now(timezone.utc)
    cutoff = (started - timedelta(minutes=10)).isoformat()
    counts = {"sent": 0, "failed": 0, "skipped": 0}
    cfg = _load_alert_config()
    if not should_alert("Critical", cfg):
        return counts
    with _connection(db_path) as conn:
        given_up = conn.execute(
            "UPDATE alert_outbox SET status='exhausted' WHERE created_at < ? "
            "AND (status='failed' OR (status='sending' AND updated_at < ?))",
            ((started - _GIVE_UP_AFTER).isoformat(), cutoff),
        ).rowcount
        rows = conn.execute(
            "SELECT run_id,brief_json,attempts FROM alert_outbox "
            "WHERE status IN ('pending','failed') OR (status='sending' AND updated_at < ?) "
            "ORDER BY created_at LIMIT ?",
            (cutoff, max(1, min(int(limit), 500))),
        ).fetchall()
    if given_up:
        logger.warning(
            "[ALERT] Gave up on %d alert(s) that could not be delivered for %d days.",
            given_up,
            _GIVE_UP_AFTER.days,
        )
    for run_id, raw_brief, attempts in rows:
        now = datetime.now(timezone.utc).isoformat()
        with _connection(db_path) as conn:
            cur = conn.execute(
                "UPDATE alert_outbox SET status='sending',attempts=attempts+1,updated_at=?,last_error=NULL "
                "WHERE run_id=? AND attempts=? "
                "AND (status IN ('pending','failed') OR (status='sending' AND updated_at < ?))",
                (now, run_id, attempts, cutoff),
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
        with _connection(db_path) as conn:
            cur = conn.execute(
                "UPDATE alert_outbox SET status=?,updated_at=?,last_error=? "
                "WHERE run_id=? AND status='sending' AND attempts=?",
                (
                    status,
                    datetime.now(timezone.utc).isoformat(),
                    error,
                    run_id,
                    attempts + 1,
                ),
            )
        if cur.rowcount == 1:
            counts[status] += 1
    return counts
