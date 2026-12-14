"""Audit #7: retention follows AI_TELEMETRY_DB_PATH and covers agent data."""

import sqlite3

from detection.store import DetectionStore
from scripts import prune


def test_prune_uses_configured_db_and_agent_data(tmp_path, monkeypatch):
    db = tmp_path / "custom.db"
    events = tmp_path / "events"
    events.mkdir()
    for day in ("2020-01-01", "2099-01-01"):
        (events / f"{day}.jsonl").write_text("", encoding="utf-8")
        (events / f"{day}.lock").write_text("", encoding="utf-8")
    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(db))
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(events))
    monkeypatch.setattr(
        prune, "ROOT", tmp_path
    )  # keep away from the real data/processed

    DetectionStore(db).close()  # creates the agent tables
    with sqlite3.connect(db) as c:
        c.execute(
            "INSERT INTO agent_events_processed VALUES('old','2020-01-01T00:00:00+00:00')"
        )
        c.execute(
            "INSERT INTO agent_events_processed VALUES('new','2099-01-01T00:00:00+00:00')"
        )
        c.execute("INSERT INTO agent_bigrams VALUES('a','^','x',5)")

    assert prune.main() == 0
    with sqlite3.connect(db) as c:
        assert [
            r[0] for r in c.execute("SELECT event_id FROM agent_events_processed")
        ] == ["new"]
        assert (
            c.execute("SELECT COUNT(*) FROM agent_bigrams").fetchone()[0] == 1
        )  # baseline kept
    assert sorted(p.name for p in events.iterdir()) == [
        "2099-01-01.jsonl",
        "2099-01-01.lock",
    ]


def test_prune_never_creates_a_missing_db(tmp_path, monkeypatch):
    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(tmp_path / "none.db"))
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(tmp_path / "ev"))
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    assert prune.main() == 0
    assert not (tmp_path / "none.db").exists()


def test_raw_retention_keeps_the_live_cache(tmp_path):
    """Review P2-08: raw_days is honoured; the current cache is never removed."""
    import os
    import time

    raw = tmp_path / "raw"
    raw.mkdir()
    old = time.time() - 200 * 86400
    for name in (
        "telemetry_logs.json",
        "telemetry_logs.meta.json",
        "export-2025.json",
        "x.tmp",
    ):
        (raw / name).write_text("{}", encoding="utf-8")
        os.utime(raw / name, (old, old))
    (raw / "fresh.json").write_text("{}", encoding="utf-8")
    (raw / "subdir").mkdir()
    assert prune.prune_raw(raw, 90) == 2
    assert sorted(p.name for p in raw.iterdir()) == [
        "fresh.json",
        "subdir",
        "telemetry_logs.json",
        "telemetry_logs.meta.json",
    ]
    assert prune.prune_raw(tmp_path / "missing", 90) == 0
