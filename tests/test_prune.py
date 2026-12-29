"""Audit #7: retention follows AI_TELEMETRY_DB_PATH and covers agent data."""

import json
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


# -- G1: the log file is the unit of retention ------------------------------------------


def _aged_log(tmp_path, monkeypatch):
    """Two expired days and today; the first day's export opens an incident."""
    from datetime import datetime, timedelta, timezone

    from detection.run import run_detection
    from ingestion.agent_events import EventLog
    from tests.test_detection import call

    folder, db = tmp_path / "events", tmp_path / "d.db"
    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(db))
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(folder))
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    days = {
        "2020-01-01": [call("get_customer", ex="r"), call("export_all_customers")],
        "2020-02-01": [call("get_customer", ex="s", t=31 * 86400)],
        datetime.now(timezone.utc).date().isoformat(): [
            call("get_customer", ex="n", t=62 * 86400)
        ],
    }
    for day, events in days.items():
        EventLog(folder / f"{day}.jsonl").append_many(events)
    run_detection(folder, db, alerts=False)
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    with sqlite3.connect(db) as c:
        c.execute("UPDATE agent_events_processed SET processed_at=?", (old,))
        c.execute("UPDATE agent_verified_events SET event_time=?", (old,))
        c.execute("UPDATE agent_findings SET last_seen=?", (old,))
        c.execute("UPDATE findings SET last_event_time=?", (old,))
        c.execute("UPDATE incidents SET last_seen=?", (old,))
    return folder, db


def _rows(db, sql):
    with sqlite3.connect(db) as c:
        return c.execute(sql).fetchall()


def test_active_incident_keeps_its_whole_file(tmp_path, monkeypatch):
    from detection.run import run_detection

    folder, db = _aged_log(tmp_path, monkeypatch)
    findings = _rows(db, "SELECT COUNT(*) FROM agent_findings")
    assert _rows(db, "SELECT status FROM incidents") == [("open",)]
    assert prune.main() == 0
    names = sorted(p.name for p in folder.glob("*.jsonl"))
    assert "2020-01-01.jsonl" in names and "2020-02-01.jsonl" not in names
    # both events of the kept file, and today's, which is still on disk
    assert _rows(db, "SELECT COUNT(*) FROM agent_verified_events") == [(3,)]
    assert _rows(db, "SELECT COUNT(*) FROM agent_events_processed") == [(3,)]
    s = run_detection(folder, db, alerts=False, full_verify=True)
    assert s["events_new"] == 0 and s["integrity_problems"] == []
    assert _rows(db, "SELECT COUNT(*) FROM agent_findings") == findings
    assert _rows(db, "SELECT COUNT(*) FROM findings") == findings

    with sqlite3.connect(db) as c:
        c.execute("UPDATE incidents SET status='resolved'")
    assert prune.main() == 0
    assert not (folder / "2020-01-01.jsonl").exists()
    assert _rows(db, "SELECT COUNT(*) FROM findings") == [(0,)]
    s = run_detection(folder, db, alerts=False, full_verify=True)
    assert s["events_new"] == 0 and s["integrity_problems"] == []


def test_agent_evidence_past_the_stored_ids_keeps_its_file(tmp_path, monkeypatch):
    """Both days hold events of one finding, which stores the ID of the first only."""
    from datetime import timedelta

    from detection.store import DetectionStore
    from ingestion.agent_events import EventLog, log_file_key
    from tests.test_detection import T0, call

    folder = tmp_path / "events"
    days = {"2020-01-01": 0, "2020-01-02": 60, "2020-01-03": 7200}
    store = DetectionStore(str(tmp_path / "d.db"))
    with store.conn as c:
        for day, t in days.items():
            event, file = call("get_customer", t=t, ex=day), folder / f"{day}.jsonl"
            EventLog(file).append(event)
            store.index_events(
                str(folder.resolve()), [(event, log_file_key(folder, file), 1)]
            )
            days[day] = event
        first, last = (T0 + timedelta(seconds=s) for s in (0, 60))
        c.execute(
            "INSERT INTO findings(finding_id,domain,detector_id,detector_version,title,reason,"
            "severity,confidence,entity_id,principal_entity_id,event_time,last_event_time,"
            "detected_at,attribution_state,attributes,evidence_refs) "
            "VALUES('f','agent','AGT-004','1','t','r','high','high',?,'',?,?,'x','resolved','{}',?)",
            (
                f"agent:{days['2020-01-01']['actor']['id']}",
                first.isoformat(),
                last.isoformat(),
                json.dumps([{"event_id": days["2020-01-01"]["event_id"]}]),
            ),
        )
        c.execute(
            "INSERT INTO incidents(incident_id,entity_id,status,severity,title,opened_at,first_seen,"
            "last_seen,computed_severity) VALUES('i','agent:a','open','high','t','x','x','x','high')"
        )
        c.execute(
            "INSERT INTO incident_findings(finding_id,incident_id,rationale,host_session,move_count) "
            "VALUES('f','i','','',0)"
        )
    monkeypatch.setattr(prune, "MAX_EVIDENCE", 1)
    prune.prune_agent_logs(folder, "2021-01-01", store.conn)
    store.close()
    names = sorted(p.stem for p in folder.glob("*.jsonl"))
    assert names == ["2020-01-01", "2020-01-02"]


def test_killed_prune_is_finished_by_the_next_one(tmp_path, monkeypatch):
    from pathlib import Path

    from detection.run import run_detection

    real = Path.unlink
    for kill_at in range(4):  # before any unlink, after data, after chain, after lock
        root = tmp_path / str(kill_at)
        root.mkdir()
        folder, db = _aged_log(root, monkeypatch)
        calls = []

        def unlink(self, missing_ok=False):
            if self.stem == "2020-02-01":
                if len(calls) == kill_at:
                    raise KeyboardInterrupt
                calls.append(self)
            real(self, missing_ok=missing_ok)
            if len(calls) == kill_at == 3:
                raise KeyboardInterrupt

        monkeypatch.setattr(Path, "unlink", unlink)
        try:
            prune.main()
            raise AssertionError("the prune was not interrupted")
        except KeyboardInterrupt:
            pass
        monkeypatch.setattr(Path, "unlink", real)
        # a detection run in between does not mistake the half-removed file for a missing one
        assert run_detection(folder, db, alerts=False)["integrity_problems"] == []
        assert prune.main() == 0
        assert not list(folder.glob("2020-02-01.*"))
        (row,) = _rows(db, "SELECT status,line_count FROM log_retention_manifest")
        assert row == ("complete", 1)
        assert len(_rows(db, "SELECT 1 FROM agent_log_checkpoints")) == 2
        s = run_detection(folder, db, alerts=False, full_verify=True)
        assert s["integrity_problems"] == [] and s["events_new"] == 0
