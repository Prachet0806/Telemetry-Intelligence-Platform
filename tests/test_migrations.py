"""One place owns the schema, on SQLite and (when TIP_TEST_DB_URL is set) PostgreSQL."""

import re
from pathlib import Path

import pytest

import reporting.migrations as migrations
from detection.run import run_detection
from ingestion.agent_events import EventLog, log_file_key
from reporting.db import connect, open_database, run_ddl, table_names
from reporting.migrations import (
    MIGRATIONS,
    SchemaVersionError,
    current_version,
    migrate,
)
from tests.test_detection import call

ROOT = Path(__file__).resolve().parents[1]
OLD_SCHEMA = ROOT / "tests" / "fixtures" / "schema_a6b948e.sql"
HEAD = len(MIGRATIONS)


def _old_database(db):
    conn = open_database(db)
    for statement in migrations._statements(OLD_SCHEMA.read_text(encoding="utf-8")):
        run_ddl(conn, statement)
    conn.execute("INSERT INTO watermark VALUES('cloudwatch','2026-12-01T00:00:00Z')")
    conn.commit()
    conn.close()


def _version(db):
    conn = open_database(db)
    try:
        return current_version(conn)
    finally:
        conn.close()


def _columns(db):
    conn = open_database(db)
    try:
        return {
            t: [
                d[0]
                for d in conn.execute(f"SELECT * FROM {t} WHERE 1=0").description  # nosec B608
            ]
            for t in table_names(conn)
            if not t.startswith("sqlite_")
        }
    finally:
        conn.close()


def test_new_database_is_built_at_head_on_first_use(db):
    connect(db).close()
    assert _version(db) == HEAD


def test_old_database_is_refused_then_migrates_to_the_same_schema(db, tmp_path, capsys):
    _old_database(db)
    with pytest.raises(SchemaVersionError, match="python -m reporting.migrations"):
        connect(db)
    assert "schema_version" not in _columns(db)  # refusing wrote nothing
    assert migrations.main(["--db", db]) == 0
    assert _version(db) == HEAD
    conn = connect(db)
    assert conn.execute("SELECT source FROM watermark").fetchall() == [("cloudwatch",)]
    assert migrate(conn) == []  # running it again changes nothing
    conn.close()
    fresh = str(tmp_path / "fresh.db")
    connect(fresh).close()
    assert _columns(db) == _columns(fresh)


def test_interrupted_migration_restarts_to_head(db, monkeypatch):
    _old_database(db)
    before = _columns(db)

    def killed(conn):
        raise KeyboardInterrupt

    monkeypatch.setattr(migrations, "MIGRATIONS", [*MIGRATIONS, killed])
    conn = open_database(db)
    with pytest.raises(KeyboardInterrupt):
        migrate(conn)
    conn.close()
    assert _columns(db) == before
    monkeypatch.undo()
    assert migrations.main(["--db", db]) == 0
    assert _version(db) == HEAD


def test_code_older_than_the_database_refuses_to_write(db):
    conn = connect(db)
    conn.execute("INSERT INTO schema_version VALUES(?,'later')", (HEAD + 1,))
    conn.commit()
    conn.close()
    with pytest.raises(SchemaVersionError, match="update this installation"):
        connect(db)
    assert migrations.main(["--db", db]) == 1


def test_parallel_first_use_builds_the_schema_once(db):
    from concurrent.futures import ThreadPoolExecutor

    with ThreadPoolExecutor(6) as pool:
        for f in [pool.submit(connect, db) for _ in range(6)]:
            f.result().close()
    assert _version(db) == HEAD


# agent_lookup_buckets is not here: past hours were never counted, so it starts at the upgrade.
_LEARNED = (
    "agent_rate_buckets",
    "agent_read_buckets",
    "agent_bulk_call_buckets",
    "agent_bulk_record_buckets",
    "agent_bigrams",
    "agent_executions",
    "agent_findings",
    "findings",
    "agent_events_processed",
)


def _learned(db):
    conn = open_database(db)
    try:
        out = {}
        for t in _LEARNED:
            cur = conn.execute(f"SELECT * FROM {t}")  # nosec B608
            cols = [d[0] for d in cur.description]
            drop = {"processed_at", "detected_at"} & set(cols)
            out[t] = sorted(
                tuple(v for c, v in zip(cols, row) if c not in drop)
                for row in cur.fetchall()
            )
        return out
    finally:
        conn.close()


def _undo_migrations(conn):
    """The schema as a6b948e left it: everything after version 1 removed."""
    for table in (
        *("schema_version", "log_retention_manifest", "cloud_verified_events"),
        *("agent_sessions", "findings", "finding_history", "cloud_sessions"),
        *("incident_links", "incident_owner", "correlation_runs", "shadow_state"),
        *("shadow_incidents", "shadow_incident_findings", "shadow_incident_history"),
        *("shadow_incident_links", "shadow_alert_keys", "agent_lookup_buckets"),
    ):
        run_ddl(conn, f"DROP TABLE {table}")
    run_ddl(conn, "DROP INDEX incident_findings_by_incident")
    for column in (
        *(
            "level",
            "rationale",
            "matched_finding_id",
            "host_session",
            "binding_version",
        ),
        *("move_count", "deferred_entity_id", "deferred_reason", "deferred_at"),
    ):
        run_ddl(conn, f"ALTER TABLE incident_findings DROP COLUMN {column}")
    conn.execute("UPDATE incidents SET entity_id=substr(entity_id,7)")
    run_ddl(conn, "ALTER TABLE incidents DROP COLUMN computed_severity")
    run_ddl(conn, "ALTER TABLE incidents RENAME COLUMN entity_id TO agent_id")
    for table in ("incidents", "incident_findings", "incident_history"):
        run_ddl(conn, f"ALTER TABLE {table} RENAME TO agent_{table}")
    run_ddl(conn, "ALTER TABLE agent_exec_state DROP COLUMN other_tools")
    for column in ("log_file", "line_number"):
        run_ddl(conn, f"ALTER TABLE agent_verified_events DROP COLUMN {column}")


def test_indexed_but_unmarked_event_is_detected_once_after_migrating(db, tmp_path):
    """An older version that indexed an event and died before detecting it."""
    log = tmp_path / "events.jsonl"
    first = [call("get_customer", ex="r", t=0), call("list_tickets", "ticketing", t=1)]
    late = call("export_all_customers", ex="late", t=2)
    control = str(tmp_path / "control.db")
    EventLog(log).append_many(first)
    run_detection(log, db, alerts=False)
    run_detection(log, control, alerts=False)
    EventLog(log).append(late)
    run_detection(log, control, alerts=False)

    # Index the late event and move the checkpoint past it, without detecting or marking it.
    source = open_database(control)
    row = source.execute(
        "SELECT log_path,event_id,agent_id,event_time,event_type,payload "
        "FROM agent_verified_events WHERE event_id=?",
        (late["event_id"],),
    ).fetchone()
    key = log_file_key(log, log)
    checkpoint = source.execute(
        "SELECT * FROM agent_log_checkpoints WHERE file_path=?", (key,)
    ).fetchone()
    source.close()
    conn = open_database(db)
    _undo_migrations(conn)
    conn.execute("INSERT INTO agent_verified_events VALUES(?,?,?,?,?,?)", row)
    conn.execute("DELETE FROM agent_log_checkpoints")
    conn.execute("INSERT INTO agent_log_checkpoints VALUES(?,?,?,?,?,?,?)", checkpoint)
    conn.commit()
    conn.close()

    assert migrations.main(["--db", db]) == 0
    conn = open_database(db)
    assert conn.execute("SELECT COUNT(*) FROM agent_events_processed").fetchone() == (
        2,
    )
    assert conn.execute(
        "SELECT line_number FROM agent_verified_events ORDER BY line_number"
    ).fetchall() == [(1,), (2,), (3,)]
    conn.close()
    assert run_detection(log, db, alerts=False)["events_new"] == 1
    assert _learned(db) == _learned(control)
    assert run_detection(log, db, alerts=False)["events_new"] == 0


def test_files_pruned_before_the_manifest_existed_are_not_missing(tmp_path):
    folder, db = tmp_path / "events", str(tmp_path / "t.db")
    for day in ("2020-01-01", "2099-01-01"):
        EventLog(folder / f"{day}.jsonl").append(call("get_customer", ex=day))
    run_detection(folder, db, alerts=False)
    conn = open_database(db)
    _undo_migrations(conn)
    conn.commit()
    conn.close()
    for file in list(folder.iterdir()):
        file.unlink()
    assert migrations.main(["--db", db]) == 0
    (problem,) = run_detection(folder, db, alerts=False)["integrity_problems"]
    assert problem.startswith("2099-01-01.jsonl")


def test_only_migrations_create_tables():
    found = [
        str(p.relative_to(ROOT))
        for d in "api common dashboard decision detection explainability ingestion ml "
        "processing reporting scenarios scripts demo".split()
        for p in (ROOT / d).rglob("*.py")
        if re.search(r"CREATE\s+TABLE", p.read_text(encoding="utf-8"), re.I)
    ]
    assert found == [str(Path("reporting/migrations.py"))]


@pytest.mark.parametrize("owner", ["detection", "correlation"])
def test_cutover_keeps_incidents_and_alerts_nothing_twice(
    db, tmp_path, monkeypatch, owner
):
    """On a database written before the incident tables were unified."""
    from correlation.owner import set_owner
    from correlation.run import run_correlation
    from detection.incidents import list_incidents, set_status
    from tests.test_detection import listing
    from tests.test_incidents import _alert_config

    sent = []
    _alert_config(monkeypatch, "Moderate")
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert",
        lambda brief, idempotency_key=None: sent.append(idempotency_key) or True,
    )
    log = EventLog(tmp_path / "events.jsonl")
    log.append_many(
        [
            listing({"export_all_customers": "a" * 64}),
            call("export_all_customers", ex="x"),
            call("export_all_customers", ex="y", t=5 * 3600),
            call("get_customer", ex="z", agent="unknown-agent"),
        ]
    )
    run_detection(log.path, db)
    first = min(i["incident_id"] for i in list_incidents(db))
    set_status(first, "false_positive", "ana", "expected", db)

    def state():
        keep = (
            "incident_id",
            "agent_id",
            "status",
            "severity",
            "title",
            "alerted_severity",
        )
        conn = open_database(db)
        try:
            table = (
                "incidents" if "incidents" in table_names(conn) else "agent_incidents"
            )
            entity = "entity_id" if table == "incidents" else "'agent:'||agent_id"
            columns = ",".join(entity if k == "agent_id" else k for k in keep)
            return sorted(conn.execute(f"SELECT {columns} FROM {table}").fetchall())  # nosec B608
        finally:
            conn.close()

    before, alerts = state(), list(sent)
    assert len(before) == 3 and len(alerts) == 3
    conn = open_database(db)
    _undo_migrations(conn)
    conn.commit()
    conn.close()
    assert state() == before
    assert migrations.main(["--db", db]) == 0
    assert state() == before
    set_owner(owner, db)
    for _ in range(2):
        run_detection(log.path, db)
        run_correlation(db)
    assert state() == before and sent == alerts
