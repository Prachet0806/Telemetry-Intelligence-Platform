# decision/triage_store.py
"""Persisted action triage & status (#13). SQLite-backed, shared DB with history."""

from __future__ import annotations

import sqlite3
from datetime import datetime, timezone
from pathlib import Path

from reporting.db import connect, connect_readonly, rows_as_dicts

_SCHEMA = """
CREATE TABLE IF NOT EXISTS triage(
    run_id TEXT, action_id TEXT, title TEXT, owner TEXT, priority TEXT,
    status TEXT DEFAULT 'open', updated_at TEXT,
    PRIMARY KEY (run_id, action_id));
CREATE TABLE IF NOT EXISTS triage_events(
    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
    action_id TEXT NOT NULL, old_status TEXT NOT NULL, new_status TEXT NOT NULL,
    actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);
"""


def _conn(db_path: Path | str | None = None):
    return connect(db_path, _SCHEMA)


_read_conn = connect_readonly


def init_run(run_id: str, actions: list[dict], db_path=None) -> None:
    now = datetime.now(timezone.utc).isoformat()
    with _conn(db_path) as c:
        for a in actions:
            c.execute(
                "INSERT INTO triage(run_id,action_id,title,owner,priority,status,updated_at)"
                " VALUES(?,?,?,?,?,'open',?) ON CONFLICT DO NOTHING",
                (
                    run_id,
                    a.get("id"),
                    a.get("title"),
                    a.get("owner"),
                    a.get("priority"),
                    now,
                ),
            )


def allowed_transitions(status: str) -> list[str]:
    transitions = {
        "open": ["open", "in_progress", "skipped"],
        "in_progress": ["in_progress", "open", "done", "skipped"],
        "done": ["done", "in_progress"],
        "skipped": ["skipped", "open", "in_progress"],
    }
    return transitions.get(status, [])


def set_status(
    run_id: str,
    action_id: str,
    status: str,
    db_path=None,
    actor: str = "unknown",
    reason: str = "",
) -> None:
    if status not in ("open", "in_progress", "done", "skipped"):
        raise ValueError(f"bad status {status!r}")
    now = datetime.now(timezone.utc).isoformat()
    with _conn(db_path) as c:
        row = c.execute(
            "SELECT status FROM triage WHERE run_id=? AND action_id=?",
            (run_id, action_id),
        ).fetchone()
        if not row:
            raise KeyError(f"unknown triage action {action_id!r} for run {run_id!r}")
        old_status = row[0]
        if status not in allowed_transitions(old_status):
            raise ValueError(f"transition {old_status!r} -> {status!r} is not allowed")
        if status == old_status and not reason:
            return
        # Compare-and-set: if another user changed the status since the read above,
        # refuse rather than log a transition from a state that no longer holds.
        cur = c.execute(
            "UPDATE triage SET status=?, updated_at=? WHERE run_id=? AND action_id=? AND status=?",
            (status, now, run_id, action_id, old_status),
        )
        if cur.rowcount != 1:
            raise ValueError(
                f"status of {action_id!r} changed concurrently; reload and retry"
            )
        c.execute(
            "INSERT INTO triage_events(run_id,action_id,old_status,new_status,actor,reason,changed_at) "
            "VALUES(?,?,?,?,?,?,?)",
            (
                run_id,
                action_id,
                old_status,
                status,
                str(actor)[:128],
                str(reason)[:1000],
                now,
            ),
        )


def get_run(run_id: str, db_path=None) -> list[dict]:
    c = _read_conn(db_path)
    if c is None:
        return []
    try:
        return rows_as_dicts(
            c.execute(
                "SELECT * FROM triage WHERE run_id=? ORDER BY action_id", (run_id,)
            )
        )
    except sqlite3.OperationalError:
        return []
    finally:
        c.close()
