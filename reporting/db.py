"""The one place that opens the shared SQLite database.

History, triage, the alert outbox, briefing quality and agent findings all live
in one file: ``AI_TELEMETRY_DB_PATH``, else data/history.db. Every module opens
it through here so path, timeouts and WAL mode never drift apart.
"""

from __future__ import annotations

import os
import sqlite3
from pathlib import Path

DEFAULT_DB = Path(__file__).resolve().parents[1] / "data" / "history.db"


def db_path(path: str | Path | None = None) -> Path:
    return Path(path) if path else Path(os.getenv("AI_TELEMETRY_DB_PATH", str(DEFAULT_DB)))


def connect(path: str | Path | None = None, schema: str = "") -> sqlite3.Connection:
    """Writable connection; creates the file and runs ``schema`` (CREATE IF NOT EXISTS)."""
    p = db_path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    conn = sqlite3.connect(str(p), timeout=30.0, check_same_thread=False)
    # WAL lets the pipeline, dashboard and API read while one process writes.
    conn.execute("PRAGMA journal_mode=WAL;")
    conn.execute("PRAGMA busy_timeout=5000;")
    conn.execute("PRAGMA synchronous=NORMAL;")
    if schema:
        conn.executescript(schema)
    return conn


def connect_readonly(path: str | Path | None = None) -> sqlite3.Connection | None:
    """Read-only connection, or None when the database does not exist yet. Never creates it."""
    p = db_path(path)
    if not p.is_file():
        return None
    return sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)
