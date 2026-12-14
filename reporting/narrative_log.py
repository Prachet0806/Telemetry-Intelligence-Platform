# reporting/narrative_log.py
"""Quality log for executive briefings: who wrote each one, how fast, and was it consistent.

Every generated briefing is recorded with its source (Gemini or the
deterministic template), why it fell back if it did, latency, and whether the
text states the brief's severity and exposure. No briefing text is stored.
"""

from __future__ import annotations

import math
import sqlite3
from collections import Counter
from datetime import datetime, timezone

from reporting.db import connect, connect_readonly

_SCHEMA = """
CREATE TABLE IF NOT EXISTS narrative_events(
    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, generated_at TEXT NOT NULL,
    source TEXT NOT NULL, fallback_reason TEXT, model TEXT, latency_ms INTEGER,
    severity_ok INTEGER NOT NULL, exposure_ok INTEGER NOT NULL);
"""


def _conn(db_path=None):
    return connect(db_path, _SCHEMA)


def record_narrative(result, run_id: str | None = None, db_path=None) -> None:
    """Persist one NarrativeResult (see reporting.narrative_generator)."""
    with _conn(db_path) as c:
        c.execute(
            "INSERT INTO narrative_events(run_id,generated_at,source,fallback_reason,model,"
            "latency_ms,severity_ok,exposure_ok) VALUES(?,?,?,?,?,?,?,?)",
            (
                run_id,
                datetime.now(timezone.utc).isoformat(),
                result.source,
                result.fallback_reason,
                result.model,
                result.latency_ms,
                int(result.consistency["severity_mentioned"]),
                int(result.consistency["exposure_mentioned"]),
            ),
        )


def _percentile(values: list[int], fraction: float) -> int | None:
    if not values:
        return None
    ordered = sorted(values)
    return ordered[max(0, math.ceil(len(ordered) * fraction) - 1)]


def narrative_quality(db_path=None, limit: int = 500) -> dict:
    """Share written by Gemini, fallback reasons, consistency pass rates, latency."""
    empty = {
        "briefings": 0,
        "genai_share": None,
        "fallback_reasons": {},
        "consistency_pass_rate": None,
        "genai_consistency_pass_rate": None,
        "genai_p50_latency_ms": None,
        "genai_p95_latency_ms": None,
    }
    c = connect_readonly(db_path)
    if c is None:
        return empty
    try:
        rows = c.execute(
            "SELECT source,fallback_reason,latency_ms,severity_ok,exposure_ok FROM narrative_events"
            " ORDER BY event_id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    except sqlite3.OperationalError:
        return empty
    finally:
        c.close()
    if not rows:
        return empty
    genai = [r for r in rows if r[0] == "genai"]
    passed = [bool(r[3] and r[4]) for r in rows]
    genai_passed = [bool(r[3] and r[4]) for r in genai]
    latencies = [r[2] for r in genai if isinstance(r[2], int)]
    return {
        "briefings": len(rows),
        "genai_share": len(genai) / len(rows),
        "fallback_reasons": dict(
            Counter(r[1] for r in rows if r[0] == "fallback" and r[1])
        ),
        "consistency_pass_rate": sum(passed) / len(rows),
        "genai_consistency_pass_rate": sum(genai_passed) / len(genai)
        if genai
        else None,
        "genai_p50_latency_ms": _percentile(latencies, 0.50),
        "genai_p95_latency_ms": _percentile(latencies, 0.95),
    }
