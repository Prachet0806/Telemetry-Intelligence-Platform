# reporting/recommendation_metrics.py
"""Recommendation follow-through: which playbook actions people actually act on.

Reads the triage tables written by decision/triage_store.py and the runs table
written by reporting/history_store.py (same SQLite file). Read-only.

For each recommended action (grouped by its title across runs):
  recommended   - how many runs recommended it
  done/skipped/in_progress/open - current status counts
  done_rate     - done / recommended
  skip_rate     - skipped / recommended
  resolved_rate - (done + skipped) / recommended
  median_hours_to_done - run timestamp -> first transition to "done"
  recent_skip_reasons  - up to three latest non-empty reasons given when skipping
"""

from __future__ import annotations

import os
import sqlite3
from datetime import datetime
from pathlib import Path

import pandas as pd

_DB = Path(__file__).resolve().parents[1] / "data" / "history.db"
STATUSES = ("done", "skipped", "in_progress", "open")
COLUMNS = [
    "title", "priority", "owner", "recommended", *STATUSES, "done_rate", "skip_rate",
    "resolved_rate", "median_hours_to_done", "recent_skip_reasons",
]


def _read_conn(db_path=None):
    p = Path(db_path) if db_path else Path(os.getenv("AI_TELEMETRY_DB_PATH", str(_DB)))
    if not p.is_file():
        return None
    return sqlite3.connect(p.resolve().as_uri() + "?mode=ro", uri=True, timeout=5.0)


def _tables(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}


def _hours(start: str | None, end: str | None) -> float | None:
    try:
        delta = datetime.fromisoformat(end.replace("Z", "+00:00")) - datetime.fromisoformat(
            start.replace("Z", "+00:00")
        )
    except (AttributeError, TypeError, ValueError):
        return None
    hours = delta.total_seconds() / 3600
    return hours if hours >= 0 else None


def follow_through(db_path=None) -> pd.DataFrame:
    """One row per recommended action title, most-recommended first."""
    conn = _read_conn(db_path)
    if conn is None:
        return pd.DataFrame(columns=COLUMNS)
    try:
        tables = _tables(conn)
        if "triage" not in tables:
            return pd.DataFrame(columns=COLUMNS)
        triage = pd.read_sql_query(
            "SELECT run_id, action_id, title, owner, priority, status FROM triage", conn
        )
        events = (
            pd.read_sql_query(
                "SELECT run_id, action_id, new_status, reason, changed_at FROM triage_events"
                " ORDER BY changed_at, event_id",
                conn,
            )
            if "triage_events" in tables
            else pd.DataFrame(columns=["run_id", "action_id", "new_status", "reason", "changed_at"])
        )
        runs = (
            pd.read_sql_query("SELECT run_id, timestamp FROM runs", conn)
            if "runs" in tables
            else pd.DataFrame(columns=["run_id", "timestamp"])
        )
    finally:
        conn.close()
    if triage.empty:
        return pd.DataFrame(columns=COLUMNS)

    triage["title"] = triage["title"].fillna(triage["action_id"]).astype(str)
    started = dict(zip(runs["run_id"], runs["timestamp"]))
    first_done = (
        events[events["new_status"] == "done"]
        .groupby(["run_id", "action_id"])["changed_at"].first().to_dict()
    )
    triage["hours_to_done"] = [
        _hours(started.get(run), first_done.get((run, action)))
        if status == "done" else None
        for run, action, status in zip(triage["run_id"], triage["action_id"], triage["status"])
    ]
    skips = events[(events["new_status"] == "skipped") & (events["reason"].fillna("").str.strip() != "")]
    skips = skips.merge(triage[["run_id", "action_id", "title"]], on=["run_id", "action_id"])

    rows = []
    for title, part in triage.groupby("title", sort=False):
        counts = part["status"].value_counts()
        n = len(part)
        hours = pd.to_numeric(part["hours_to_done"], errors="coerce").dropna()
        reasons = skips[skips["title"] == title]["reason"].str.strip().tolist()[-3:][::-1]
        row = {
            "title": title,
            "priority": part["priority"].mode().iat[0] if part["priority"].notna().any() else None,
            "owner": part["owner"].mode().iat[0] if part["owner"].notna().any() else None,
            "recommended": n,
            **{s: int(counts.get(s, 0)) for s in STATUSES},
        }
        row["done_rate"] = row["done"] / n
        row["skip_rate"] = row["skipped"] / n
        row["resolved_rate"] = (row["done"] + row["skipped"]) / n
        row["median_hours_to_done"] = float(hours.median()) if len(hours) else None
        row["recent_skip_reasons"] = " | ".join(reasons)
        rows.append(row)
    return (
        pd.DataFrame(rows, columns=COLUMNS)
        .sort_values(["recommended", "done_rate"], ascending=[False, False])
        .reset_index(drop=True)
    )


def summary(table: pd.DataFrame) -> dict:
    """Portfolio-level follow-through across every recommended action."""
    total = int(table["recommended"].sum()) if not table.empty else 0
    if not total:
        return {"recommended": 0, "done_rate": None, "skip_rate": None,
                "resolved_rate": None, "most_skipped": None}
    done, skipped = int(table["done"].sum()), int(table["skipped"].sum())
    skipped_rows = table[table["skipped"] > 0]
    most_skipped = (
        skipped_rows.sort_values(["skip_rate", "skipped"], ascending=False).iloc[0]["title"]
        if not skipped_rows.empty else None
    )
    return {
        "recommended": total,
        "done_rate": done / total,
        "skip_rate": skipped / total,
        "resolved_rate": (done + skipped) / total,
        "most_skipped": most_skipped,
    }
