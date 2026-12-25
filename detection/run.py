"""Run agent detection over the proxy event log.

    python -m detection.run [--log data/agent_events] [--db data/history.db]

Only events not seen by an earlier run are evaluated, so reruns are idempotent.
Findings, baseline updates and the processed-event marks commit together.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import sys
from collections import Counter
from pathlib import Path
from datetime import datetime, timedelta, timezone

import yaml

from detection.blueprints import (
    BLUEPRINT_DIR,
    load_blueprints,
    load_tool_classes,
)
from detection.detectors import DETECTORS, Context, baseline_updates
from detection.incidents import alert_brief, correlate, incident_detail, mark_alerted
from detection.store import DetectionStore
from common.env import is_development
from ingestion.agent_events import (
    DEFAULT_EVENTS_PATH,
    LogIntegrityError,
    log_file_key,
    log_files,
    torn_tails,
    validate_agent_event,
    _log_keys,
    validate_evidence_config,
    verified_lines,
)

THRESHOLDS_PATH = (
    Path(__file__).resolve().parents[1] / "config" / "agent_detection.yaml"
)

# section -> key -> (type, minimum). Unknown keys are errors: a typo must not
# silently fall back to a default.
_THRESHOLD_SPEC: dict[str, dict[str, tuple[type, float]]] = {
    "failed_call_burst": {"min_failures": (int, 1), "window_seconds": (float, 1)},
    "correlation": {"window_minutes": (int, 1), "state_hours": (int, 1)},
    "call_rate": {
        "bucket_minutes": (int, 1),
        "warmup_buckets": (int, 0),
        "z_threshold": (float, 0.1),
        "min_calls": (int, 0),
    },
    "novel_sequence": {"warmup_executions": (int, 0)},
    "sensitive_reads": {
        "z_threshold": (float, 0.1),
        "min_records": (int, 0),
        "min_bulk_records": (int, 0),
        "min_bulk_calls": (int, 0),
    },
    "incidents": {"window_minutes": (int, 1)},
}


def load_thresholds(path=THRESHOLDS_PATH) -> dict:
    data = yaml.safe_load(Path(path).read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict):
        raise ValueError(f"{Path(path).name} must be a mapping")
    for section, values in data.items():
        spec = _THRESHOLD_SPEC.get(section)
        if spec is None:
            raise ValueError(f"{Path(path).name}: unknown section {section!r}")
        if not isinstance(values, dict):
            raise ValueError(f"{Path(path).name}: {section} must be a mapping")
        for key, value in values.items():
            if key not in spec:
                raise ValueError(f"{Path(path).name}: unknown key {section}.{key}")
            kind, minimum = spec[key]
            ok = isinstance(value, (int, float)) and not isinstance(value, bool)
            if kind is int:
                ok = ok and float(value).is_integer()
            if not ok or value < minimum:
                raise ValueError(
                    f"{Path(path).name}: {section}.{key} must be a number >= {minimum}, got {value!r}"
                )
    return data


def run_detection(
    log_path=DEFAULT_EVENTS_PATH,
    db=None,
    blueprint_dir=BLUEPRINT_DIR,
    tool_classes_path=None,
    thresholds_path=THRESHOLDS_PATH,
    alerts: bool = True,
    full_verify: bool = False,
) -> dict:
    validate_evidence_config()
    thresholds = load_thresholds(thresholds_path)
    blueprints = load_blueprints(blueprint_dir)
    tool_classes = load_tool_classes(tool_classes_path)
    store = DetectionStore(db)
    try:
        store.lock_run()
        new, total, rejected, indexed, checkpoints, problems = _verified_fresh(
            log_path, store, full_verify
        )
        # Stable: coarse clocks tie, and log order is the true order for ties.
        new.sort(key=lambda e: e["event_time"])
        minutes = int((thresholds.get("call_rate") or {}).get("bucket_minutes", 60))
        store.check_baseline_config(minutes)
        ctx = Context(blueprints, tool_classes, store, thresholds)
        findings = [f for detect in DETECTORS for f in detect(new, ctx)]
        state_hours = int((thresholds.get("correlation") or {}).get("state_hours", 24))
        rate, reads, bigrams, execs, hashes, state = baseline_updates(
            new, findings, minutes, tool_classes, store, state_hours
        )
        store.commit_run(
            new,
            findings,
            rate_counts=rate,
            read_counts=reads,
            bigrams=bigrams,
            executions=execs,
            tool_hashes=hashes,
            state=state,
            audit=_audit(new, findings, minutes),
            log_path=str(Path(log_path).resolve()),
            indexed_events=indexed,
            log_checkpoints=checkpoints,
        )
        incidents = [
            (_record_integrity_incident(store, log_path, p), p) for p in problems
        ]
    finally:
        store.close()
    integrity_alerts = _alert_integrity(incidents, db) if alerts else 0
    window = int((thresholds.get("incidents") or {}).get("window_minutes", 60))
    escalated = correlate(db, window)
    queued = _alert(escalated, db) if alerts else 0
    return {
        "events_total": total,
        "events_new": len(new),
        "rejected_lines": rejected,
        "integrity_problems": problems,
        "torn_tails": [f.name for f in torn_tails(log_path)],
        "findings": len(findings),
        "by_rule": dict(Counter(f.rule_id for f in findings)),
        "incidents_escalated": len(escalated),
        "alerts_queued": queued + integrity_alerts,
    }


def _log_identity(file: Path, trust: str) -> str:
    parts = [trust]
    for path in (file, file.with_suffix(".chain")):
        try:
            st = path.stat()
        except FileNotFoundError:
            parts.append("missing")
        else:
            parts.append(
                f"{st.st_dev}:{st.st_ino}:{st.st_size}:{st.st_mtime_ns}:{st.st_ctime_ns}"
            )
    return "|".join(parts)


def _verified_fresh(log_path, store: DetectionStore, full_verify: bool):
    """New verified events. A file that fails verification contributes nothing and is reported
    in the last item; the other files are still processed."""
    new: dict[str, dict] = {}
    indexed: dict[str, dict] = {}
    batch: dict[str, dict] = {}
    total = rejected = 0
    checkpoints = []
    problems: list[str] = []
    production = not is_development()
    approved_ids = {os.getenv("TIP_EVIDENCE_KEY_ID", "k1")}
    approved_ids.update(os.getenv("TIP_PREVIOUS_EVIDENCE_KEY_IDS", "").split(","))
    approved_digests = {f"hmac-sha256:{key}" for key in approved_ids if key}
    trust = hashlib.sha256(
        json.dumps(
            [production, sorted(approved_digests), _log_keys()], sort_keys=True
        ).encode()
    ).hexdigest()
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=1)).isoformat()
    today = now.date().isoformat()
    log_key = str(Path(log_path).resolve())

    def flush() -> None:
        fresh = store.unprocessed(list(batch))
        missing = store.unindexed(log_key, list(batch))
        for event_id, event in batch.items():
            if event_id in fresh:
                file_new.setdefault(event_id, event)
            if event_id in missing:
                file_indexed.setdefault(event_id, event)
        batch.clear()

    for file in log_files(log_path):
        file_new: dict[str, dict] = {}
        file_indexed: dict[str, dict] = {}
        file_key = log_file_key(log_path, file)
        identity = _log_identity(file, trust)
        checkpoint = store.log_checkpoint(file_key)
        # Reverify the active shard every run. Closed, unchanged daily shards get
        # a full chain scan at least daily, and immediately after any identity change.
        closed = (
            file.parent == Path(log_path) and len(file.stem) == 10 and file.stem < today
        )
        if (
            closed
            and not full_verify
            and checkpoint
            and identity == checkpoint[0]
            and checkpoint[3] >= cutoff
        ):
            total += checkpoint[1]
            rejected += checkpoint[2]
            continue
        file_total = file_rejected = line_number = 0
        last_link = ""
        head = (checkpoint[4], checkpoint[5]) if checkpoint and checkpoint[4] else None
        skip_lines = 0
        if checkpoint and not full_verify and checkpoint[0].split("|", 1)[0] == trust:
            skip_lines = checkpoint[4]
            file_total, file_rejected = checkpoint[1:3]
        try:
            for line_number, line, last_link in verified_lines(
                file, head, recover=True
            ):
                if line_number <= skip_lines:
                    continue
                try:
                    event = validate_agent_event(json.loads(line))
                except (ValueError, TypeError):
                    file_rejected += 1
                    continue
                if production and event["event_type"] == "agent.tool.invoked":
                    if event["evidence"].get("digest") not in approved_digests:
                        raise LogIntegrityError(
                            f"{file.name}: line {line_number} has an unapproved evidence key ID"
                        )
                if event["event_type"] == "trace.span":
                    event["span"]["name"] = event["span"]["category"]
                file_total += 1
                batch.setdefault(event["event_id"], event)
                if len(batch) == 500:
                    flush()
        except (LogIntegrityError, OSError) as exc:
            batch.clear()
            problems.append(str(exc))
            continue
        flush()
        for event_id, event in file_new.items():
            new.setdefault(event_id, event)
        for event_id, event in file_indexed.items():
            indexed.setdefault(event_id, event)
        total += file_total
        rejected += file_rejected
        if identity == _log_identity(file, trust):
            checkpoints.append(
                (
                    file_key,
                    identity,
                    file_total,
                    file_rejected,
                    now.isoformat(),
                    line_number,
                    last_link,
                )
            )
    for event in store.indexed_unprocessed(log_key):
        new.setdefault(event["event_id"], event)
    problems += [
        f"{Path(name).name}: log file is missing and was not removed by retention"
        for name in store.missing_logs(log_key)
    ]
    return (
        list(new.values()),
        total,
        rejected,
        indexed.values(),
        checkpoints,
        problems,
    )


def _record_integrity_incident(store: DetectionStore, log_path, problem: str) -> str:
    """Record only detector-generated details in the trusted database. Returns the incident ID."""
    key = hashlib.sha256(f"{Path(log_path).resolve()}|{problem}".encode()).hexdigest()
    now = datetime.now(timezone.utc).isoformat()
    with store.conn:
        store.conn.execute(
            "INSERT INTO agent_integrity_incidents VALUES(?,?,?,?,?) "
            "ON CONFLICT(incident_id) DO UPDATE SET last_seen=excluded.last_seen",
            (key, str(Path(log_path).resolve()), problem, now, now),
        )
    return key


def _alert_integrity(incidents: list[tuple[str, str]], db) -> int:
    """One alert per integrity incident: its agents are unmonitored until someone looks."""
    from reporting.alert_outbox import enqueue_alert

    queued = 0
    for key, problem in incidents:
        queued += enqueue_alert(
            f"INTEGRITY-{key[:16]}",
            {
                "Severity": "High",
                "Executive Summary": f"Agent log integrity problem: {problem}. "
                "Events in this file are not being analysed.",
                "Recommended Actions": [
                    "Preserve the file, find out who or what changed it, then move it aside and "
                    "acknowledge it with python -m detection.run --acknowledge-missing."
                ],
                "Confidence Level": "High",
                "Estimated Financial Exposure": "N/A (agent security incident)",
                "Signal Summary": {"integrity_incident": key[:16]},
            },
            db_path=db,
        )
    return queued


def _audit(new: list[dict], findings, minutes: int) -> dict:
    """Which of this run's calls the baselines learned, and which findings kept the rest out."""
    calls = {e["event_id"] for e in new if e["event_type"] == "agent.tool.invoked"}
    exclusions = {
        f.finding_id: len(calls & f.all_evidence_ids)
        for f in findings
        if f.severity != "low"
    }
    excluded = calls & {
        i for f in findings if f.severity != "low" for i in f.all_evidence_ids
    }
    return {
        "bucket_minutes": minutes,
        "learned": len(calls) - len(excluded),
        "excluded": len(excluded),
        "exclusions": {k: v for k, v in exclusions.items() if v},
    }


def _alert(escalated: list[dict], db) -> int:
    """One alert per incident per severity level, through the durable outbox."""
    from reporting.alert_outbox import dispatch_pending, enqueue_alert
    from reporting.notifications import _load_alert_config, should_alert

    queued = 0
    cfg = _load_alert_config()
    for inc in escalated:
        detail = incident_detail(inc["incident_id"], db)
        if detail is None or detail["severity"] != inc["severity"]:
            continue
        brief = alert_brief(detail, sorted({f["rule_id"] for f in detail["findings"]}))
        if should_alert(
            brief["Severity"], cfg
        ):  # below min_severity: stays unalerted, may escalate later
            generation = inc["alert_generation"]
            suffix = f"-{generation}" if generation is not None else ""
            queued += enqueue_alert(
                f"{inc['incident_id']}{suffix}-{inc['severity']}",
                brief,
                db_path=db,
                cfg=cfg,
            )
            mark_alerted(inc["incident_id"], inc["severity"], db)
    dispatch_pending(db_path=db)
    return queued


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Run agent-security detectors over the MCP proxy log."
    )
    p.add_argument("--log", default=str(DEFAULT_EVENTS_PATH))
    p.add_argument(
        "--db",
        default=None,
        help="SQLite path (default: AI_TELEMETRY_DB_PATH or data/history.db)",
    )
    p.add_argument(
        "--reset-baselines",
        metavar="REASON",
        help="Forget learned behaviour (e.g. after changing bucket_minutes or a poisoned baseline)",
    )
    p.add_argument(
        "--full-verify", action="store_true", help="Reverify all retained log shards"
    )
    p.add_argument(
        "--acknowledge-missing",
        nargs=2,
        metavar=("FILE", "REASON"),
        help="Record why a log file is gone, so it stops being reported as missing",
    )
    args = p.parse_args(argv)
    if args.acknowledge_missing:
        store = DetectionStore(args.db)
        try:
            store.acknowledge_missing(args.log, *args.acknowledge_missing)
        except ValueError as exc:
            print(f"[DETECT] {exc}", file=sys.stderr)
            return 1
        finally:
            store.close()
        print(f"[DETECT] {args.acknowledge_missing[0]} acknowledged as missing")
        return 0
    if args.reset_baselines:
        store = DetectionStore(args.db)
        try:
            print(
                f"[DETECT] baselines reset; now version {store.reset_baselines(args.reset_baselines)}"
            )
        finally:
            store.close()
        return 0
    try:
        s = run_detection(args.log, args.db, full_verify=args.full_verify)
    except (ValueError, OSError) as exc:
        print(f"[DETECT] {exc}", file=sys.stderr)
        return 1
    print(
        f"[DETECT] {s['events_new']} new of {s['events_total']} events; "
        f"{s['findings']} finding(s) {s['by_rule']}; "
        f"{s['incidents_escalated']} incident(s) new or escalated, {s['alerts_queued']} alert(s) queued"
    )
    for problem in s["integrity_problems"]:
        print(f"[INTEGRITY] {problem}")
    if s["torn_tails"]:
        print(
            f"[WARN] unfinished append(s) set aside after a crash, not used as evidence: "
            f"{', '.join(s['torn_tails'])}"
        )
    if s["rejected_lines"]:
        print(
            f"[WARN] {s['rejected_lines']} malformed log line(s) rejected; see load_agent_events"
        )
    return int(bool(s["integrity_problems"]))


if __name__ == "__main__":
    sys.exit(main())
