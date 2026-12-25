"""G1: one place owns the schema, on SQLite and (when TIP_TEST_DB_URL is set) PostgreSQL."""

import os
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
PG_URL = os.getenv("TIP_TEST_DB_URL", "")
HEAD = len(MIGRATIONS)


@pytest.fixture(params=["sqlite", "postgres"])
def db(request, tmp_path):
    if request.param == "sqlite":
        return str(tmp_path / "t.db")
    if not PG_URL.startswith("postgres"):
        pytest.skip("set TIP_TEST_DB_URL to run")
    import psycopg

    with psycopg.connect(PG_URL, autocommit=True) as c:
        c.execute("DROP SCHEMA public CASCADE")
        c.execute("CREATE SCHEMA public")
    return PG_URL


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


_LEARNED = (
    "agent_rate_buckets",
    "agent_read_buckets",
    "agent_bulk_call_buckets",
    "agent_bulk_record_buckets",
    "agent_bigrams",
    "agent_executions",
    "agent_findings",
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
        "schema_version",
        "log_retention_manifest",
        "cloud_verified_events",
        "agent_sessions",
    ):
        run_ddl(conn, f"DROP TABLE {table}")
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
