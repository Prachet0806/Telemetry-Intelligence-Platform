"""Every table in the shared database, as ordered migrations. No other module creates tables.

A new, empty database is built at the latest version on first use. An existing one is upgraded
only when asked:

    python -m reporting.migrations [--db PATH_OR_URL]

Stop every TIP process and back up the database first. All pending migrations run in one
transaction, so an interrupted upgrade leaves the database as it was; run the command again.
To go back to older code, restore the backup.

To change the schema, append a migration. Never edit one that has been released.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any, Callable

# Version 1 is the schema as it was before migrations existed, so it must accept a database
# that already has some or all of these tables.
_BASELINE = """
-- reporting/history_store.py
CREATE TABLE IF NOT EXISTS runs(
    run_id TEXT PRIMARY KEY, timestamp TEXT, severity TEXT,
    exposure REAL, anomaly_rate REAL, high_risk_pct REAL,
    total_events INTEGER, brief_json TEXT);
CREATE TABLE IF NOT EXISTS watermark(
    source TEXT PRIMARY KEY, last_event_time TEXT);
CREATE TABLE IF NOT EXISTS source_events(
    source TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT,
    first_seen_at TEXT NOT NULL, PRIMARY KEY(source,event_id));
CREATE TABLE IF NOT EXISTS source_rejects(
    source TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT, reason TEXT NOT NULL,
    first_seen_at TEXT NOT NULL, PRIMARY KEY(source,event_id));
CREATE TABLE IF NOT EXISTS run_lease(
    name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at TEXT NOT NULL);

-- reporting/narrative_log.py
CREATE TABLE IF NOT EXISTS narrative_events(
    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, generated_at TEXT NOT NULL,
    source TEXT NOT NULL, fallback_reason TEXT, model TEXT, latency_ms INTEGER,
    severity_ok INTEGER NOT NULL, exposure_ok INTEGER NOT NULL);

-- decision/triage_store.py
CREATE TABLE IF NOT EXISTS triage(
    run_id TEXT, action_id TEXT, title TEXT, owner TEXT, priority TEXT,
    status TEXT DEFAULT 'open', updated_at TEXT,
    PRIMARY KEY (run_id, action_id));
CREATE TABLE IF NOT EXISTS triage_events(
    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
    action_id TEXT NOT NULL, old_status TEXT NOT NULL, new_status TEXT NOT NULL,
    actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);

-- reporting/alert_outbox.py
CREATE TABLE IF NOT EXISTS alert_outbox(
    run_id TEXT PRIMARY KEY, brief_json TEXT NOT NULL, status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, last_error TEXT);

-- detection/store.py
CREATE TABLE IF NOT EXISTS agent_verified_events(
    log_path TEXT NOT NULL, event_id TEXT NOT NULL, agent_id TEXT NOT NULL, event_time TEXT NOT NULL,
    event_type TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(log_path, event_id));
CREATE INDEX IF NOT EXISTS agent_verified_events_by_agent
    ON agent_verified_events(log_path, agent_id, event_time, event_id);
CREATE INDEX IF NOT EXISTS agent_verified_events_by_time
    ON agent_verified_events(log_path, event_time, event_id);
CREATE TABLE IF NOT EXISTS agent_log_checkpoints(
    file_path TEXT PRIMARY KEY, identity TEXT NOT NULL, event_count INTEGER NOT NULL,
    rejected_count INTEGER NOT NULL, checked_at TEXT NOT NULL,
    line_count INTEGER NOT NULL, chain_head TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_integrity_incidents(
    incident_id TEXT PRIMARY KEY, log_path TEXT NOT NULL, problem TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_detection_mutex(id INTEGER PRIMARY KEY);
INSERT INTO agent_detection_mutex VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS agent_events_processed(
    event_id TEXT PRIMARY KEY, processed_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_findings(
    finding_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,
    agent_id TEXT NOT NULL, reason TEXT NOT NULL, blueprint_version TEXT,
    execution_ids TEXT NOT NULL, evidence_event_ids TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, detected_at TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_tool_definitions(
    server_id TEXT NOT NULL, tool TEXT NOT NULL, sha256 TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(server_id, tool));
CREATE TABLE IF NOT EXISTS agent_rate_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_read_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_bulk_record_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_bulk_call_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE IF NOT EXISTS agent_finding_evidence_counts(
    finding_id TEXT PRIMARY KEY, evaluated_count INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS agent_exec_state(
    agent_id TEXT NOT NULL, scope TEXT NOT NULL, execution_id TEXT NOT NULL,
    last_tool TEXT NOT NULL, last_time TEXT NOT NULL, reads TEXT NOT NULL,
    PRIMARY KEY(agent_id, scope, execution_id));
CREATE TABLE IF NOT EXISTS agent_failure_state(
    event_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_time TEXT NOT NULL,
    server_id TEXT NOT NULL, tool TEXT NOT NULL, scope TEXT NOT NULL, execution_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_baseline_meta(
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_baseline_audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_at TEXT NOT NULL, baseline_version TEXT NOT NULL,
    bucket_minutes TEXT NOT NULL, events_learned INTEGER NOT NULL, events_excluded INTEGER NOT NULL,
    exclusions TEXT NOT NULL, note TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_bigrams(
    agent_id TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY(agent_id, a, b));
CREATE TABLE IF NOT EXISTS agent_executions(
    agent_id TEXT NOT NULL, execution_id TEXT NOT NULL, first_seen TEXT NOT NULL,
    PRIMARY KEY(agent_id, execution_id));

-- detection/incidents.py
CREATE TABLE IF NOT EXISTS agent_incident_mutex(id INTEGER PRIMARY KEY);
INSERT INTO agent_incident_mutex VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS agent_incidents(
    incident_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, status TEXT NOT NULL,
    severity TEXT NOT NULL, title TEXT NOT NULL, opened_at TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, alerted_severity TEXT);
CREATE TABLE IF NOT EXISTS agent_incident_findings(
    finding_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_incident_history(
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, old_status TEXT,
    new_status TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);
"""


def _retention_manifest(conn: Any) -> None:
    """Which log files retention removed, so any other missing file is an integrity incident."""
    conn.execute(
        "CREATE TABLE log_retention_manifest("
        "file_key TEXT PRIMARY KEY, line_count INTEGER NOT NULL, last_link TEXT NOT NULL, "
        "reason TEXT NOT NULL, status TEXT NOT NULL, updated_at TEXT NOT NULL)"
    )
    # Earlier versions removed old files without a record. Accept those that are already gone
    # and past retention; anything newer is reported as missing by the next detection run.
    from scripts.prune import history_days

    now = datetime.now(timezone.utc)
    cutoff_day = (now - timedelta(days=history_days())).date().isoformat()
    for (key,) in conn.execute(
        "SELECT file_path FROM agent_log_checkpoints"
    ).fetchall():
        file = Path(json.loads(key)[1])
        if file.stem < cutoff_day and len(file.stem) == 10 and not file.exists():
            conn.execute(
                "INSERT INTO log_retention_manifest VALUES(?,0,'',?,'complete',?)",
                (key, "removed before the manifest existed", now.isoformat()),
            )
            conn.execute("DELETE FROM agent_log_checkpoints WHERE file_path=?", (key,))


_CLOUD_EVIDENCE = """
-- ingestion/cloud_evidence.py
CREATE TABLE cloud_verified_events(
    recipient_account_id TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT NOT NULL,
    indexed_at TEXT NOT NULL, issuer_arn TEXT NOT NULL, session_instance TEXT NOT NULL,
    source_identity TEXT NOT NULL, log_file TEXT NOT NULL, line_number INTEGER NOT NULL,
    payload TEXT NOT NULL, PRIMARY KEY(recipient_account_id, event_id));
CREATE INDEX cloud_verified_events_by_session
    ON cloud_verified_events(recipient_account_id, issuer_arn, session_instance);
CREATE INDEX cloud_verified_events_by_identity ON cloud_verified_events(source_identity);
CREATE INDEX cloud_verified_events_by_line ON cloud_verified_events(log_file, line_number);
"""


def _agent_sessions(conn: Any) -> None:
    """Session registry, and where in the log each indexed event is."""
    from reporting.db import run_ddl

    for statement in _statements(
        """
CREATE TABLE agent_sessions(
    agent_id TEXT NOT NULL, host_session TEXT NOT NULL, first_seen TEXT NOT NULL,
    last_seen TEXT NOT NULL, key_id TEXT NOT NULL, log_file TEXT NOT NULL,
    line_number INTEGER NOT NULL, line TEXT NOT NULL, previous_link TEXT NOT NULL,
    link TEXT NOT NULL, PRIMARY KEY(agent_id, host_session));
CREATE INDEX agent_sessions_by_host ON agent_sessions(host_session);
ALTER TABLE agent_verified_events ADD COLUMN log_file TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_verified_events ADD COLUMN line_number INTEGER NOT NULL DEFAULT 0;
"""
    ):
        run_ddl(conn, statement)
    # Only used to order events with equal times, so a file that can't be read is no problem.
    for (key,) in conn.execute(
        "SELECT file_path FROM agent_log_checkpoints"
    ).fetchall():
        log, name = json.loads(key)
        rows = []
        try:
            with open(name, "rb") as file:
                for number, line in enumerate(file, 1):
                    try:
                        rows.append((key, number, log, json.loads(line)["event_id"]))
                    except (ValueError, TypeError, KeyError):
                        continue
        except OSError:
            continue
        conn.executemany(
            "UPDATE agent_verified_events SET log_file=?,line_number=? "
            "WHERE log_path=? AND event_id=? AND log_file=''",
            rows,
        )
    unmarked = conn.execute(
        "SELECT COUNT(*) FROM agent_verified_events v WHERE NOT EXISTS "
        "(SELECT 1 FROM agent_events_processed p WHERE p.event_id=v.event_id)"
    ).fetchone()[0]
    if unmarked:
        print(
            f"[MIGRATE] {unmarked} indexed event(s) were never analysed; the next run will"
        )


_FINDINGS = """
-- detection/store.py (domain agent) and cloud_detection/run.py (domain cloud)
CREATE TABLE findings(
    finding_id TEXT PRIMARY KEY, domain TEXT NOT NULL, detector_id TEXT NOT NULL,
    detector_version TEXT NOT NULL, title TEXT NOT NULL, reason TEXT NOT NULL,
    severity TEXT NOT NULL, confidence TEXT NOT NULL, entity_id TEXT NOT NULL,
    principal_entity_id TEXT NOT NULL DEFAULT '', blueprint_version TEXT,
    event_time TEXT NOT NULL, last_event_time TEXT NOT NULL, detected_at TEXT NOT NULL,
    attribution_state TEXT NOT NULL DEFAULT 'resolved',
    attribution_reason TEXT NOT NULL DEFAULT '', retracted_at TEXT, retraction_reason TEXT,
    attributes TEXT NOT NULL, evidence_refs TEXT NOT NULL, provenance TEXT NOT NULL DEFAULT '{}',
    recipient_account_id TEXT NOT NULL DEFAULT '', issuer_arn TEXT NOT NULL DEFAULT '',
    session_instance TEXT NOT NULL DEFAULT '');
CREATE INDEX findings_by_session ON findings(recipient_account_id, issuer_arn, session_instance);
CREATE TABLE finding_history(
    id INTEGER PRIMARY KEY AUTOINCREMENT, finding_id TEXT NOT NULL, field TEXT NOT NULL,
    old_value TEXT, new_value TEXT, actor TEXT NOT NULL, reason TEXT NOT NULL,
    changed_at TEXT NOT NULL);
CREATE INDEX finding_history_by_finding ON finding_history(finding_id);
CREATE TABLE cloud_sessions(
    recipient_account_id TEXT NOT NULL, issuer_arn TEXT NOT NULL, session_instance TEXT NOT NULL,
    source_identity TEXT NOT NULL, session_name TEXT NOT NULL, first_event_time TEXT NOT NULL,
    last_event_time TEXT NOT NULL, deadline TEXT NOT NULL, mapping_state TEXT NOT NULL,
    agent_id TEXT, judged TEXT NOT NULL,
    PRIMARY KEY(recipient_account_id, issuer_arn, session_instance));
CREATE INDEX cloud_sessions_by_identity ON cloud_sessions(source_identity);
ALTER TABLE cloud_verified_events ADD COLUMN analysed_at TEXT;
CREATE INDEX cloud_verified_events_by_analysis ON cloud_verified_events(analysed_at);
"""


def _canonical_findings(conn: Any) -> None:
    from reporting.db import run_ddl

    for statement in _statements(_FINDINGS):
        run_ddl(conn, statement)
    # Which host session older findings came from was not kept, so they have none.
    conn.executemany(
        "INSERT INTO findings(finding_id,domain,detector_id,detector_version,title,reason,"
        "severity,confidence,entity_id,blueprint_version,event_time,last_event_time,detected_at,"
        "attributes,evidence_refs) VALUES(?,'agent',?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [
            (
                *row[:7],
                f"agent:{row[7]}",
                *row[8:12],
                '{"host_sessions": []}',
                json.dumps([{"event_id": i} for i in json.loads(row[12])]),
            )
            for row in conn.execute(
                "SELECT finding_id,rule_id,rule_version,title,reason,severity,confidence,"
                "agent_id,blueprint_version,first_seen,last_seen,detected_at,evidence_event_ids "
                "FROM agent_findings"
            ).fetchall()
        ],
    )


# Shared by the real tables and their shadow_ copies.
_MEMBERSHIP = """level INTEGER, rationale TEXT NOT NULL DEFAULT '', matched_finding_id TEXT,
    host_session TEXT NOT NULL DEFAULT '', binding_version TEXT,
    move_count INTEGER NOT NULL DEFAULT 0, deferred_entity_id TEXT, deferred_reason TEXT,
    deferred_at TEXT"""
_LINKS = """from_id TEXT NOT NULL, to_id TEXT NOT NULL,
    kind TEXT NOT NULL CHECK(kind IN ('re_attributed_to','related_to')),
    finding_id TEXT NOT NULL, reason TEXT NOT NULL, actor TEXT NOT NULL, created_at TEXT NOT NULL,
    UNIQUE(from_id, to_id, kind, finding_id), CHECK(from_id <> to_id)"""

# correlation/. Older code refuses this database, so it can't recreate the renamed tables.
_INCIDENT_TABLES = (
    """
ALTER TABLE agent_incidents RENAME TO incidents;
ALTER TABLE incidents RENAME COLUMN agent_id TO entity_id;
ALTER TABLE incidents ADD COLUMN computed_severity TEXT NOT NULL DEFAULT '';
ALTER TABLE agent_incident_history RENAME TO incident_history;
ALTER TABLE agent_incident_findings RENAME TO incident_findings;
"""
    + "".join(
        f"ALTER TABLE incident_findings ADD COLUMN {' '.join(column.split())};\n"
        for column in _MEMBERSHIP.split(",")
    )
    + f"""
CREATE INDEX incident_findings_by_incident ON incident_findings(incident_id);
CREATE TABLE incident_links({_LINKS});
CREATE TABLE incident_owner(id INTEGER PRIMARY KEY, owner TEXT NOT NULL);
CREATE TABLE correlation_runs(
    id INTEGER PRIMARY KEY AUTOINCREMENT, started_at TEXT NOT NULL, mode TEXT NOT NULL,
    input_sha256 TEXT NOT NULL, findings INTEGER NOT NULL);
CREATE TABLE shadow_incidents(
    incident_id TEXT PRIMARY KEY, entity_id TEXT NOT NULL, status TEXT NOT NULL,
    severity TEXT NOT NULL, title TEXT NOT NULL, opened_at TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, alerted_severity TEXT,
    computed_severity TEXT NOT NULL);
CREATE TABLE shadow_incident_findings(
    finding_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL, {_MEMBERSHIP});
CREATE TABLE shadow_incident_history(
    id INTEGER PRIMARY KEY, incident_id TEXT NOT NULL, old_status TEXT,
    new_status TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);
CREATE TABLE shadow_incident_links({_LINKS});
CREATE TABLE shadow_alert_keys(alert_key TEXT PRIMARY KEY, created_at TEXT NOT NULL);
CREATE TABLE shadow_state(id INTEGER PRIMARY KEY, synced_history INTEGER);
"""
)


def _unified_incidents(conn: Any) -> None:
    from reporting.db import run_ddl

    for statement in _statements(_INCIDENT_TABLES):
        run_ddl(conn, statement)
    conn.execute(
        "UPDATE incidents SET entity_id='agent:'||entity_id,computed_severity=severity"
    )
    conn.execute("INSERT INTO incident_owner VALUES(1,'detection')")
    conn.execute("INSERT INTO shadow_state VALUES(1,NULL)")


# AGT-008's day-long count. Past hours have no row, so they are not mistaken for zero.
_LOOKUPS = """
CREATE TABLE agent_lookup_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
"""


# Whether a task has called anything but sensitive reads. Unknown for tasks under way at the
# upgrade, so they count as if they had.
_TASK_HISTORY = """
ALTER TABLE agent_exec_state ADD COLUMN other_tools INTEGER NOT NULL DEFAULT 1;
"""


MIGRATIONS: list[str | Callable[[Any], None]] = [
    _BASELINE,
    _retention_manifest,
    _CLOUD_EVIDENCE,
    _agent_sessions,
    _canonical_findings,
    _unified_incidents,
    _LOOKUPS,
    _TASK_HISTORY,
]


class SchemaVersionError(ValueError):
    """The database and this code disagree about the schema. Nothing was written."""


def _statements(script: str) -> list[str]:
    lines = [line for line in script.splitlines() if not line.startswith("--")]
    return [s.strip() for s in "\n".join(lines).split(";") if s.strip()]


def current_version(conn: Any) -> int | None:
    """The schema version, 0 for a database older than migrations, None for an empty one."""
    from reporting.db import table_names

    names = table_names(
        conn
    )  # a failed query would release PostgreSQL's migration lock
    if "schema_version" not in names:
        return 0 if names else None
    return conn.execute("SELECT MAX(version) FROM schema_version").fetchone()[0] or 0


def migrate(conn: Any) -> list[int]:
    """Apply every pending migration in one transaction. Returns the versions applied."""
    from reporting.db import begin_exclusive, run_ddl

    begin_exclusive(
        conn
    )  # a concurrent migration finishes first; then re-read the version
    try:
        version = current_version(conn) or 0
        if version > len(MIGRATIONS):
            raise SchemaVersionError(_mismatch(version))
        run_ddl(
            conn,
            "CREATE TABLE IF NOT EXISTS schema_version("
            "version INTEGER PRIMARY KEY, applied_at TEXT NOT NULL)",
        )
        applied = []
        for number, step in enumerate(MIGRATIONS[version:], version + 1):
            if callable(step):
                step(conn)
            else:
                for statement in _statements(step):
                    run_ddl(conn, statement)
            conn.execute(
                "INSERT INTO schema_version VALUES(?,?)",
                (number, datetime.now(timezone.utc).isoformat()),
            )
            applied.append(number)
        conn.commit()
        return applied
    except BaseException:
        conn.rollback()
        raise


def _mismatch(version: int) -> str:
    if version > len(MIGRATIONS):
        return (
            f"the database is at schema version {version} but this code only knows "
            f"{len(MIGRATIONS)}: update this installation. Nothing was written"
        )
    return (
        f"the database is at schema version {version} and this code needs {len(MIGRATIONS)}: "
        "stop TIP, back up the database, then run python -m reporting.migrations. "
        "Nothing was written"
    )


def check_version(conn: Any) -> None:
    """Refuse a database that is behind or ahead of this code; build an empty one."""
    version = current_version(conn)
    if version is None:
        migrate(conn)
    elif version != len(MIGRATIONS):
        raise SchemaVersionError(_mismatch(version))
    else:
        conn.commit()  # PostgreSQL opened a transaction for the check


def main(argv: list[str] | None = None) -> int:
    from reporting.db import open_database

    p = argparse.ArgumentParser(description="Upgrade the shared TIP database.")
    p.add_argument("--db", default=None, help="SQLite path or PostgreSQL URL")
    args = p.parse_args(argv)
    conn = open_database(args.db)
    try:
        applied = migrate(conn)
    except SchemaVersionError as exc:
        print(f"[MIGRATE] {exc}", file=sys.stderr)
        return 1
    finally:
        conn.close()
    print(
        f"[MIGRATE] applied {applied}; now at version {len(MIGRATIONS)}"
        if applied
        else f"[MIGRATE] already at version {len(MIGRATIONS)}"
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
