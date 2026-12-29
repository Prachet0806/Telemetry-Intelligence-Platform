# scripts/prune.py
"""Data retention / archival (#backlog): TTL pruning per config/retention.yaml."""

from __future__ import annotations

import json
import re
import shutil
import sys
import time
from datetime import datetime, timedelta, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from correlation.owner import lock_incidents  # noqa: E402
from detection.blueprints import parse_time  # noqa: E402
from detection.detectors import MAX_EVIDENCE  # noqa: E402
from detection.store import MANIFEST_UPSERT  # noqa: E402
from ingestion.agent_events import (  # noqa: E402
    events_path,
    _last_link,
    is_day_file,
    log_file_key,
    log_files,
)
from ingestion.cloud_evidence import log_path as cloud_log_path  # noqa: E402
from reporting.db import connect, connect_readonly, table_names  # noqa: E402

# Agent tables pruned by their own time column. Bigrams and trusted tool hashes are
# kept: they are the learned baseline, not history. Events and processed marks follow
# their log file (prune_agent_logs).
_AGENT_TABLES = {
    "agent_rate_buckets": "bucket_start",
    "agent_read_buckets": "bucket_start",
    "agent_lookup_buckets": "bucket_start",
    "agent_bulk_call_buckets": "bucket_start",
    "agent_bulk_record_buckets": "bucket_start",
    "agent_baseline_audit": "run_at",
    "correlation_runs": "started_at",
    "shadow_alert_keys": "created_at",
    "agent_executions": "first_seen",
}
_RUN_ID = re.compile(r"^[A-Za-z0-9_-]{1,80}$")


def _days(value, default: int) -> int:
    try:
        days = int(value)
    except (TypeError, ValueError):
        return default
    return days if days > 0 else default


# The live cache and its metadata are the current input, however old their timestamps.
_RAW_KEEP = {"telemetry_logs.json", "telemetry_logs.meta.json"}


def prune_raw(raw_dir: Path, days: int, now: float | None = None) -> int:
    """Delete raw telemetry files (exports, old copies, stale temp files) older than ``days``.

    The current cache is never removed; directories and links are left alone; a file that
    vanishes mid-run (another process cleaning up) is not an error.
    """
    if not raw_dir.is_dir():
        return 0
    cutoff = (now or time.time()) - days * 86400
    removed = 0
    for path in raw_dir.iterdir():
        try:
            if (
                path.name in _RAW_KEEP
                or path.is_symlink()
                or not path.is_file()
                or path.stat().st_mtime >= cutoff
            ):
                continue
            path.unlink(missing_ok=True)
            removed += 1
        except OSError as exc:
            print(f"[RETENTION] could not remove raw file {path.name}: {exc}")
    if removed:
        print(f"[RETENTION] removed {removed} raw file(s) older than {days} days")
    return removed


_ACTIVE_FINDINGS = (
    "SELECT f.finding_id FROM incident_findings f "
    "JOIN incidents i ON i.incident_id=f.incident_id "
    "WHERE i.status IN ('open','investigating')"
)


def _event_ids(file: Path) -> tuple[set[str], int]:
    """The event IDs in a log file, and its number of lines."""
    ids, lines = set(), 0
    with file.open("rb") as f:
        for lines, line in enumerate(f, 1):
            try:
                ids.add(json.loads(line)["event_id"])
            except (ValueError, TypeError, KeyError):
                continue
    return ids, lines


def _files_during(conn, log: str, finding: list, cloud: bool) -> set[str]:
    """Files with any event of the finding's AWS session, or of its agent, while it lasted."""
    entity, first, last, *session = finding
    if cloud:
        table = "cloud_verified_events"
        where, args = (
            "recipient_account_id=? AND issuer_arn=? AND session_instance=?",
            session,
        )
    else:
        table = "agent_verified_events"
        where, args = "log_path=? AND agent_id=?", [log, entity.removeprefix("agent:")]
    times = [
        parse_time(t).astimezone(timezone.utc).isoformat(timespec="microseconds")
        for t in (first, last)
    ]
    return {
        file
        for (file,) in conn.execute(
            f"SELECT DISTINCT log_file FROM {table} WHERE {where} "  # nosec B608
            "AND event_time>=? AND event_time<=?",
            (*args, *times),
        ).fetchall()
    }


def _remove_log(file: Path) -> None:
    """The data file goes first, so a half-removed log is never mistaken for a whole one."""
    for path in (file, file.with_suffix(".chain"), file.with_suffix(".lock")):
        path.unlink(missing_ok=True)


def prune_agent_logs(path: Path, cutoff: str, conn=None, *, cloud: bool = False) -> int:
    """Delete daily event files from before the cutoff, then the index rows and processed
    marks of events that no remaining file holds.

    A file that an active incident uses as evidence is kept whole. Each removal is recorded as
    pending, done, then marked complete, so a killed run is finished by the next one and any
    other missing file is an integrity incident. A single-file log is left alone: proxies may be
    appending to it.

    ``cloud``: a cloud evidence log, whose index rows go with their file.
    """
    old = [f for f in log_files(path) if is_day_file(path, f) and f.stem < cutoff[:10]]
    if conn is None:  # no database, so nothing was ever indexed or can be recorded
        for file in old:
            _remove_log(file)
        return len(old)

    now = datetime.now(timezone.utc).isoformat()
    log = str(path.resolve())
    with conn:
        conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")
        evidence, needed = set(), set()
        for refs, *finding in conn.execute(
            "SELECT evidence_refs,entity_id,event_time,last_event_time,recipient_account_id,"
            "issuer_arn,session_instance FROM findings WHERE domain=? "
            f"AND finding_id IN ({_ACTIVE_FINDINGS})",  # nosec B608
            ("cloud" if cloud else "agent",),
        ).fetchall():
            ids = [ref["event_id"] for ref in json.loads(refs)]
            evidence.update(ids)
            if len(ids) >= MAX_EVIDENCE:  # it may rest on more events than it stores
                needed |= _files_during(conn, log, finding, cloud)
        due = {}
        for file in old:
            ids, lines = _event_ids(file)
            key = log_file_key(path, file)
            if key not in needed and ids.isdisjoint(evidence):
                due[key] = file
                conn.execute(
                    MANIFEST_UPSERT,
                    (
                        key,
                        lines,
                        _last_link(file.with_suffix(".chain")),
                        f"older than {cutoff[:10]}",
                        "pending",
                        now,
                    ),
                )
        for (key,) in conn.execute(
            "SELECT file_key FROM log_retention_manifest WHERE status='pending'"
        ).fetchall():
            owner, name = json.loads(key)
            if owner != log or key in due:
                continue
            if Path(
                name
            ).exists():  # an incident needs it since the run that was killed
                conn.execute(
                    "DELETE FROM log_retention_manifest WHERE file_key=?", (key,)
                )
            else:
                due[key] = Path(name)

    removed = 0
    for key, file in due.items():
        try:
            _remove_log(file)
        except (
            OSError
        ) as exc:  # in use on Windows; still pending, so the next run retries
            print(f"[RETENTION] could not remove {file.name}: {exc}")
            continue
        with conn:
            conn.execute(
                "UPDATE log_retention_manifest SET status='complete',updated_at=? WHERE file_key=?",
                (now, key),
            )
            conn.execute("DELETE FROM agent_log_checkpoints WHERE file_path=?", (key,))
            conn.execute("DELETE FROM cloud_verified_events WHERE log_file=?", (key,))
        removed += 1
    if removed:
        kind = "cloud" if cloud else "agent"
        print(
            f"[RETENTION] removed {removed} {kind} event file(s) before {cutoff[:10]}"
        )
    if not cloud:
        _prune_event_rows(path, cutoff, conn)
    return removed


def prune_agent_sessions(cutoff: str, conn) -> None:
    """Drop sessions unused since the cutoff, unless a stored cloud event still names one.

    When several agents claim a session, their rows go together: dropping one would make the
    other look undisputed.
    """
    with conn:
        conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")
        conn.execute(
            "DELETE FROM agent_sessions WHERE last_seen < ? AND host_session NOT IN "
            "(SELECT host_session FROM agent_sessions WHERE last_seen >= ?) AND NOT EXISTS "
            "(SELECT 1 FROM cloud_verified_events c "
            "WHERE c.source_identity=agent_sessions.host_session)",
            (cutoff, cutoff),
        )


def _prune_event_rows(path: Path, cutoff: str, conn) -> None:
    """Dropping a mark while its event can still be read would make that event look new."""
    with conn:
        conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")
        rows = conn.execute(
            "SELECT log_path,event_id FROM agent_verified_events WHERE event_time < ?",
            (cutoff,),
        ).fetchall()
        marks = conn.execute(
            "SELECT event_id FROM agent_events_processed WHERE processed_at < ?",
            (cutoff,),
        ).fetchall()
        if not rows and not marks:
            return
        logs = {
            log
            for (log,) in conn.execute(
                "SELECT DISTINCT log_path FROM agent_verified_events"
            ).fetchall()
        }
        files = {f.resolve() for f in log_files(path)}
        files |= {
            Path(name)
            for log, name in (
                json.loads(key)
                for (key,) in conn.execute(
                    "SELECT file_path FROM agent_log_checkpoints"
                ).fetchall()
            )
            if log in logs
        }
        # shortcut: reads every retained log into a set of IDs, about 100 MB per million events;
        # the index's log_file is not enough, because a later file can repeat an event.
        kept = set().union(*(_event_ids(f)[0] for f in files if f.exists()))
        conn.executemany(
            "DELETE FROM agent_verified_events WHERE log_path=? AND event_id=?",
            [row for row in rows if row[1] not in kept],
        )
        conn.executemany(
            "DELETE FROM agent_events_processed WHERE event_id=? AND NOT EXISTS "
            "(SELECT 1 FROM agent_verified_events v WHERE v.event_id=agent_events_processed.event_id)",
            [mark for mark in marks if mark[0] not in kept],
        )


def prune_cloud_sessions(cutoff: str, conn) -> None:
    """Drop AWS sessions whose events are gone and which no finding refers to."""
    same = " AND ".join(
        f"x.{k}=cloud_sessions.{k}"
        for k in ("recipient_account_id", "issuer_arn", "session_instance")
    )
    with conn:
        conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")
        conn.execute(
            "DELETE FROM cloud_sessions WHERE last_event_time < ? "
            f"AND NOT EXISTS (SELECT 1 FROM cloud_verified_events x WHERE {same}) "  # nosec B608
            f"AND NOT EXISTS (SELECT 1 FROM findings x WHERE {same})",
            (cutoff,),
        )


def _prune_incidents(cutoff: str, c) -> None:
    """Closed incidents, then findings no active incident uses, then what referred to either."""
    c.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")
    lock_incidents(c)
    # SQL identifiers here are code constants; every value is a bound parameter.
    for p in ("", "shadow_"):
        c.execute(
            f"DELETE FROM {p}incidents WHERE status IN ('resolved','false_positive') "  # nosec B608
            f"AND last_seen < ? AND NOT EXISTS (SELECT 1 FROM {p}incident_history h "
            f"WHERE h.incident_id={p}incidents.incident_id AND h.changed_at >= ?)",
            (cutoff, cutoff),
        )
        for table in (f"{p}incident_history", f"{p}incident_findings"):
            c.execute(
                f"DELETE FROM {table} WHERE incident_id NOT IN "  # nosec B608
                f"(SELECT incident_id FROM {p}incidents)"
            )
        c.execute(
            f"DELETE FROM {p}incident_links WHERE from_id NOT IN "  # nosec B608
            f"(SELECT incident_id FROM {p}incidents) OR to_id NOT IN "
            f"(SELECT incident_id FROM {p}incidents)"
        )
    c.execute(
        "DELETE FROM agent_findings WHERE last_seen < ? "
        f"AND finding_id NOT IN ({_ACTIVE_FINDINGS})",  # nosec B608
        (cutoff,),
    )
    # A cloud finding stays as long as its day file may, or judging the events that are left
    # would report it as new.
    c.execute(
        "DELETE FROM findings WHERE last_event_time < CASE domain WHEN 'cloud' THEN ? ELSE ? END "
        f"AND finding_id NOT IN ({_ACTIVE_FINDINGS})",  # nosec B608
        (cutoff[:10], cutoff),
    )
    c.execute(
        "DELETE FROM agent_finding_evidence_counts "
        "WHERE finding_id NOT IN (SELECT finding_id FROM agent_findings)"
    )
    for table in ("finding_history", "incident_findings", "shadow_incident_findings"):
        c.execute(
            f"DELETE FROM {table} WHERE finding_id NOT IN (SELECT finding_id FROM findings)"  # nosec B608
        )


def _config() -> dict:
    try:
        return (
            yaml.safe_load(
                (ROOT / "config" / "retention.yaml").read_text(encoding="utf-8")
            )
            or {}
        ).get("retention", {})
    except Exception:
        return {}


def history_days() -> int:
    return _days(_config().get("history_days", 365), 365)


def main() -> int:
    cfg = _config()
    hist_days = history_days()
    cutoff = (datetime.now(timezone.utc) - timedelta(days=hist_days)).isoformat()
    agent_log = Path(events_path())
    probe = connect_readonly()  # never create the database just to prune it
    if probe is None:
        prune_agent_logs(agent_log, cutoff)
        prune_agent_logs(cloud_log_path(), cutoff, cloud=True)
    else:
        probe.close()
        conn = connect()
        with conn as c:
            tables = table_names(c)
            if "runs" in tables:
                c.execute("DELETE FROM runs WHERE timestamp < ?", (cutoff,))
                if "triage" in tables:
                    c.execute(
                        "DELETE FROM triage WHERE run_id NOT IN (SELECT run_id FROM runs)"
                    )
                if "triage_events" in tables:
                    c.execute(
                        "DELETE FROM triage_events WHERE run_id NOT IN (SELECT run_id FROM runs)"
                    )
                print(f"[RETENTION] pruned history older than {cutoff}")
            if "source_events" in tables:
                c.execute("DELETE FROM source_events WHERE event_time < ?", (cutoff,))
            if "source_rejects" in tables:
                c.execute(
                    "DELETE FROM source_rejects WHERE first_seen_at < ?", (cutoff,)
                )
            if "narrative_events" in tables:
                c.execute(
                    "DELETE FROM narrative_events WHERE generated_at < ?", (cutoff,)
                )
            if not cfg.get("watermark_keep", True) and "watermark" in tables:
                c.execute("DELETE FROM watermark")
            if "alert_outbox" in tables:
                sent_days = _days(cfg.get("sent_alert_days", 90), 90)
                sent_cutoff = (
                    datetime.now(timezone.utc) - timedelta(days=sent_days)
                ).isoformat()
                c.execute(
                    "DELETE FROM alert_outbox WHERE status='sent' AND updated_at < ?",
                    (sent_cutoff,),
                )
            for table, column in _AGENT_TABLES.items():
                if table in tables:
                    # SQL identifiers here are code constants; every value is a bound parameter.
                    c.execute(f"DELETE FROM {table} WHERE {column} < ?", (cutoff,))  # nosec B608
            _prune_incidents(cutoff, c)
        prune_agent_logs(agent_log, cutoff, conn)
        prune_agent_logs(cloud_log_path(), cutoff, conn, cloud=True)
        prune_agent_sessions(cutoff, conn)
        prune_cloud_sessions(cutoff, conn)
        conn.close()
    # Keep the latest immutable snapshot; expire old snapshots and abandoned staging dirs.
    prune_raw(ROOT / "data" / "raw", _days(cfg.get("raw_days", 90), 90))
    proc_days = _days(cfg.get("processed_days", 60), 60)
    now = time.time()
    processed = ROOT / "data" / "processed"
    runs_dir = processed / "runs"
    latest_run = None
    try:
        marker = json.loads((processed / "latest.json").read_text(encoding="utf-8"))
        latest_run = marker.get("run_id") if isinstance(marker, dict) else None
        if not isinstance(latest_run, str) or not _RUN_ID.fullmatch(latest_run):
            latest_run = None
    except (OSError, json.JSONDecodeError):
        pass
    cutoff_epoch = now - proc_days * 86400
    if runs_dir.is_dir():
        for path in runs_dir.iterdir():
            try:
                if (
                    path.is_symlink()
                    or not path.is_dir()
                    or path.stat().st_mtime >= cutoff_epoch
                ):
                    continue
                if path.name.startswith(".") and path.name.endswith(".tmp"):
                    shutil.rmtree(path)
                    print(
                        f"[RETENTION] removed abandoned run staging directory {path.name}"
                    )
                elif _RUN_ID.fullmatch(path.name) and path.name != latest_run:
                    shutil.rmtree(path)
                    print(f"[RETENTION] removed expired run snapshot {path.name}")
            except OSError as exc:
                print(f"[RETENTION] could not remove {path.name}: {exc}")
    # Remove stale root-level temporary files created by older pipeline versions.
    for path in processed.glob("*.tmp"):
        try:
            if path.is_file() and now - path.stat().st_mtime > proc_days * 86400:
                path.unlink(missing_ok=True)
        except OSError as exc:
            print(f"[RETENTION] could not remove {path.name}: {exc}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
