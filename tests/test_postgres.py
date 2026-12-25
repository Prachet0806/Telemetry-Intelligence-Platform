"""The PostgreSQL profile: the same stores and flows, on PostgreSQL.

Runs only when TIP_TEST_DB_URL points at a disposable database (CI starts one);
every test starts from an empty schema.
"""

import os
import sqlite3
import threading

import pytest

URL = os.getenv("TIP_TEST_DB_URL", "")
pytestmark = pytest.mark.skipif(
    not URL.startswith("postgres"), reason="set TIP_TEST_DB_URL to run"
)


@pytest.fixture(autouse=True)
def pg(monkeypatch):
    import psycopg

    with psycopg.connect(URL, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    monkeypatch.setenv("AI_TELEMETRY_DB_URL", URL)


def test_reads_before_anything_exists_are_empty_not_errors():
    from detection.incidents import list_incidents
    from detection.store import read_findings
    from reporting.history_store import (
        get_brief,
        get_watermark,
        list_runs,
        storage_status,
    )

    assert list_runs() == [] and get_brief("x") is None and get_watermark() is None
    assert read_findings() == [] and list_incidents() == []
    assert storage_status() == "unavailable"


def test_history_upsert_and_float_precision():
    from reporting.history_store import get_brief, list_runs, record_run

    brief = {
        "Severity": "High",
        "Generated At": "2026-12-01T00:00:00+00:00",
        "Estimated Financial Exposure Raw": 123456.789012,
    }
    record_run("r1", brief, {"anomaly_rate": 0.1, "total_events": 5})
    record_run(
        "r1", {**brief, "Severity": "Low"}, {"anomaly_rate": 0.2, "total_events": 6}
    )
    (row,) = list_runs()
    assert row["severity"] == "Low" and row["total_events"] == 6
    assert row["exposure"] == pytest.approx(
        123456.789012, abs=1e-6
    )  # DOUBLE PRECISION, not float4
    assert get_brief("r1")["Severity"] == "Low"


def test_watermark_only_moves_forward_across_offsets():
    from reporting.history_store import get_watermark, set_watermark

    set_watermark("cloudwatch", "2026-01-02T00:00:00Z")
    set_watermark("cloudwatch", "2026-01-01T20:00:00-02:00")  # 22:00Z, older
    assert get_watermark().startswith("2026-01-02T00:00:00")
    set_watermark("cloudwatch", "2026-01-02T03:00:00+02:00")  # 01:00Z, newer
    assert get_watermark().startswith("2026-01-02T01:00:00")


def test_checkpoint_is_idempotent():
    from reporting.history_store import commit_ingestion_checkpoint, processed_event_ids

    events = [
        {"event_id": "e1", "timestamp": "t"},
        {"event_id": "e2", "timestamp": "t"},
    ]
    commit_ingestion_checkpoint("cloudwatch", events, "2026-01-01T00:00:00+00:00")
    commit_ingestion_checkpoint("cloudwatch", events, "2026-01-01T00:00:00+00:00")
    assert processed_event_ids("cloudwatch", ["e1", "e2", "e3"]) == {"e1", "e2"}


def test_only_one_of_many_concurrent_runs_gets_the_lease():
    """The point of PostgreSQL here: several instances, one pipeline run at a time."""
    from reporting.history_store import acquire_lease

    acquire_lease("pipeline", "warmup", -1)  # create the row and table up front
    wins, start = [], threading.Barrier(8)

    def race(i):
        start.wait()
        if acquire_lease("pipeline", f"instance-{i}", 3600):
            wins.append(i)

    threads = [threading.Thread(target=race, args=(i,)) for i in range(8)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(wins) == 1


def test_triage_and_outbox(monkeypatch):
    from decision.triage_store import get_run, init_run, set_status
    from reporting.alert_outbox import dispatch_pending, enqueue_alert

    init_run("r1", [{"id": "a1", "title": "t"}])
    init_run("r1", [{"id": "a1", "title": "t"}])  # idempotent
    set_status("r1", "a1", "in_progress", actor="ana")
    assert [r["status"] for r in get_run("r1")] == ["in_progress"]
    cfg = {
        "enabled": True,
        "webhook_url": "https://hooks.example/x",
        "min_severity": "High",
    }
    for target in (
        "reporting.notifications._load_alert_config",
        "reporting.alert_outbox._load_alert_config",
    ):
        monkeypatch.setattr(target, lambda: dict(cfg))
    sent = []
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert",
        lambda brief, idempotency_key=None: sent.append(idempotency_key) or True,
    )
    assert enqueue_alert("k1", {"Severity": "High"}) and not enqueue_alert(
        "k1", {"Severity": "High"}
    )
    assert dispatch_pending()["sent"] == 1 and sent == ["k1"]


def test_detection_incidents_and_reopen(tmp_path):
    from detection.incidents import incident_detail, list_incidents, set_status
    from detection.run import run_detection
    from detection.store import read_findings
    from ingestion.agent_events import EventLog
    from tests.test_detection import call, listing

    log = EventLog(tmp_path / "events.jsonl")
    for e in [
        listing({"export_all_customers": "a" * 64}),
        call("get_customer", ex="x"),
        call("export_all_customers", t=1, ex="x"),
        call("send_email", "ticketing", t=2, ex="x"),
    ]:
        log.append(e)
    s = run_detection(log.path, URL)
    assert s["by_rule"] == {"AGT-001": 2, "AGT-005": 1}
    assert (
        run_detection(log.path, URL)["events_new"] == 0
    )  # idempotent on PostgreSQL too
    (inc,) = list_incidents()
    assert inc["severity"] == "high"
    log.append(listing({"export_all_customers": "b" * 64}, t=10))
    run_detection(log.path, URL)
    set_status(inc["incident_id"], "resolved", "ana", "fixed")
    log.append(listing({"export_all_customers": "b" * 64}, t=20))
    run_detection(log.path, URL)
    assert (
        incident_detail(inc["incident_id"])["status"] == "open"
    )  # recurrence reopened it
    assert {f["rule_id"] for f in read_findings()} == {"AGT-001", "AGT-002", "AGT-005"}


def test_prune_on_postgres(tmp_path, monkeypatch):
    from reporting.history_store import list_runs, record_run
    from scripts import prune

    monkeypatch.setattr(prune, "ROOT", tmp_path)
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(tmp_path / "events"))
    record_run("old", {"Generated At": "2000-01-01T00:00:00+00:00"}, {})
    record_run("new", {"Generated At": "2999-01-01T00:00:00+00:00"}, {})
    assert prune.main() == 0
    assert [r["run_id"] for r in list_runs()] == ["new"]


def test_killed_prune_and_active_incidents_on_postgres(tmp_path, monkeypatch):
    """The same retention flow as tests/test_prune.py, on PostgreSQL."""
    from datetime import datetime, timedelta, timezone
    from pathlib import Path

    from detection.run import run_detection
    from ingestion.agent_events import EventLog
    from reporting.db import connect
    from scripts import prune
    from tests.test_detection import call

    folder = tmp_path / "events"
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(folder))
    EventLog(folder / "2020-01-01.jsonl").append(call("export_all_customers"))
    EventLog(folder / "2020-02-01.jsonl").append(
        call("get_customer", ex="s", t=31 * 86400)
    )
    run_detection(folder, alerts=False)
    old = (datetime.now(timezone.utc) - timedelta(days=400)).isoformat()
    conn = connect()
    with conn as c:
        for change in (
            "agent_events_processed SET processed_at",
            "agent_verified_events SET event_time",
            "agent_findings SET last_seen",
            "findings SET last_event_time",
            "incidents SET last_seen",
        ):
            c.execute(f"UPDATE {change}=?", (old,))  # nosec B608
    conn.close()
    real = Path.unlink

    def killed(self, missing_ok=False):
        if self.suffix == ".chain":
            raise KeyboardInterrupt
        real(self, missing_ok=missing_ok)

    monkeypatch.setattr(Path, "unlink", killed)
    with pytest.raises(KeyboardInterrupt):
        prune.main()
    monkeypatch.setattr(Path, "unlink", real)
    assert prune.main() == 0
    assert [p.name for p in folder.glob("*.jsonl")] == ["2020-01-01.jsonl"]
    s = run_detection(folder, alerts=False, full_verify=True)
    assert s["integrity_problems"] == [] and s["events_new"] == 0


def test_missing_table_surfaces_as_operational_error():
    from reporting.db import connect_readonly

    c = connect_readonly()
    try:
        with pytest.raises(sqlite3.OperationalError):
            c.execute("SELECT * FROM no_such_table")
        assert (
            c.execute("SELECT 1").fetchone()[0] == 1
        )  # connection still usable after rollback
    finally:
        c.close()


def test_cloud_evidence_and_sessions(tmp_path, monkeypatch):
    """Two ingesters at once store each event once; sessions and retention use the same SQL."""
    from ingestion import log_keys
    from ingestion.agent_events import EventLog
    from ingestion.cloud_evidence import ingest, stored_events
    from detection.run import run_detection
    from reporting.db import connect
    from scripts.prune import prune_agent_logs, prune_agent_sessions
    from tests.acceptance.world import cloudtrail
    from tests.test_detection import AGENT, call

    log, failures = tmp_path / "cloud", []

    def ingester():
        try:
            for n in range(1, 6):
                page = [cloudtrail(n=n, h="H1"), cloudtrail(n=n + 1, h="H1")]
                ingest([page], log=log, source_class="cloudtrail_cwl")
        except Exception as exc:
            failures.append(exc)

    connect().close()
    threads = [threading.Thread(target=ingester) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert failures == [] and len(stored_events()) == 6
    lines = sum(len(f.read_bytes().splitlines()) for f in log.rglob("*.jsonl"))
    assert lines == 6

    registry = tmp_path / "log_keys.yaml"
    registry.write_text(
        f"schema_version: 1\nkeys: {{k-a: {{agent_id: {AGENT}, status: active}}}}\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(log_keys, "REGISTRY_PATH", registry)
    monkeypatch.setenv("TIP_LOG_KEY_ID", "k-a")
    monkeypatch.setenv("TIP_LOG_KEY", "secret")
    events = tmp_path / "events"
    for t, host in enumerate(("H1", "H2", "H1")):
        EventLog(events).append(call("get_customer", t=t, host=host))
        assert run_detection(events, alerts=False)["events_new"] == 1
    conn = connect()
    query = "SELECT host_session,first_seen<last_seen FROM agent_sessions ORDER BY host_session"
    assert conn.execute(query).fetchall() == [("H1", True), ("H2", False)]
    conn.commit()
    prune_agent_sessions("2099-01-01", conn)
    assert conn.execute(query).fetchall() == [
        ("H1", True)
    ]  # stored cloud events use it
    conn.commit()
    assert prune_agent_logs(log, "2099-01-01", conn, cloud=True) == 1
    prune_agent_sessions("2099-01-01", conn)
    assert conn.execute(query).fetchall() == []
    conn.close()
    assert stored_events() == []
