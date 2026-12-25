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
from detection.sessions import add_claim, conflicts, drop_unproven, save_claims
from ingestion.agent_events import (
    DEFAULT_EVENTS_PATH,
    _GENESIS,
    LogIntegrityError,
    _chain_link,
    _log_keys,
    file_keys,
    file_label,
    is_day_file,
    log_file_key,
    log_files,
    log_identity,
    torn_tails,
    validate_agent_event,
    validate_evidence_config,
    verified_lines,
)
from ingestion.log_keys import load_log_keys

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
    index_only: bool = False,
) -> dict:
    """Index the log, then run the detectors over events they have not seen.

    Each step is its own transaction: if a detector fails, its events stay indexed and unmarked,
    and the next run picks them up from the database.
    """
    validate_evidence_config()
    thresholds = load_thresholds(thresholds_path)
    blueprints = load_blueprints(blueprint_dir)
    tool_classes = load_tool_classes(tool_classes_path)
    store = DetectionStore(db)
    new: list[dict] = []
    findings: list = []
    try:
        total, rejected, problems = _index_log(log_path, store, full_verify)
        integrity_alerts = report_integrity(store, log_path, problems, db, alerts)
        if not index_only:
            store.lock_run()
            new = store.indexed_unprocessed(str(Path(log_path).resolve()))
            # Stable: coarse clocks tie, and log order is the true order for ties.
            new.sort(key=lambda e: e["event_time"])
            minutes = int((thresholds.get("call_rate") or {}).get("bucket_minutes", 60))
            store.check_baseline_config(minutes)
            ctx = Context(blueprints, tool_classes, store, thresholds)
            findings = [f for detect in DETECTORS for f in detect(new, ctx)]
            state_hours = int(
                (thresholds.get("correlation") or {}).get("state_hours", 24)
            )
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
            )
    finally:
        store.close()
    escalated, queued = [], 0
    if not index_only:
        window = int((thresholds.get("incidents") or {}).get("window_minutes", 60))
        escalated = correlate(db, window)
        queued = _alert(escalated, db) if alerts else 0
    return {
        "events_total": total,
        "events_new": len(new),
        "rejected_lines": rejected,
        "integrity_problems": problems,
        "torn_tails": [file_label(log_path, f) for f in torn_tails(log_path)],
        "findings": len(findings),
        "by_rule": dict(Counter(f.rule_id for f in findings)),
        "incidents_escalated": len(escalated),
        "alerts_queued": queued + integrity_alerts,
    }


def _index_log(
    log_path, store: DetectionStore, full_verify: bool
) -> tuple[int, int, list[str]]:
    """Index new verified events and the sessions they prove, in one transaction.

    Returns (events, rejected lines, problems). A file that fails verification contributes
    nothing and is reported; the other files are still processed.
    """
    registry, secrets = load_log_keys(), _log_keys()
    total = rejected = 0
    problems: list[str] = []
    production = not is_development()
    approved_ids = {os.getenv("TIP_EVIDENCE_KEY_ID", "k1")}
    approved_ids.update(os.getenv("TIP_PREVIOUS_EVIDENCE_KEY_IDS", "").split(","))
    approved_digests = {f"hmac-sha256:{key}" for key in approved_ids if key}
    # Any change here, such as a moved boundary, reads every file again from its first line.
    trust = hashlib.sha256(
        json.dumps(
            [
                production,
                sorted(approved_digests),
                secrets,
                {i: [k.agent_id, k.status, k.files] for i, k in registry.items()},
            ],
            sort_keys=True,
        ).encode()
    ).hexdigest()
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=1)).isoformat()
    today = now.date().isoformat()
    log_key = str(Path(log_path).resolve())
    claims: dict = {}

    with store.conn:
        store.lock_run()
        problems += [
            f"the secret of log key {key} is missing, so its sessions can't be checked"
            for key in drop_unproven(store.conn, registry, secrets)
        ]
        for file in log_files(log_path):
            file_key, label = log_file_key(log_path, file), file_label(log_path, file)
            identity = log_identity(file, trust)
            checkpoint = store.log_checkpoint(file_key)
            # Reverify the active shard every run. Closed, unchanged daily shards get
            # a full chain scan at least daily, and immediately after any identity change.
            if (
                is_day_file(log_path, file)
                and file.stem < today
                and not full_verify
                and checkpoint
                and identity == checkpoint[0]
                and checkpoint[3] >= cutoff
            ):
                total += checkpoint[1]
                rejected += checkpoint[2]
                continue
            scan = _FileScan(store, log_key, file_key)
            head = (
                (checkpoint[4], checkpoint[5]) if checkpoint and checkpoint[4] else None
            )
            skip_lines = 0
            if (
                checkpoint
                and not full_verify
                and checkpoint[0].split("|", 1)[0] == trust
            ):
                skip_lines = checkpoint[4]
                scan.total, scan.rejected = checkpoint[1:3]
            entry, boundary, beyond = None, None, 0
            line_number, last_link = 0, _GENESIS
            try:
                keys = file_keys(log_path, file, registry)
                for line_number, line, link in verified_lines(
                    file, head, recover=True, keys=keys
                ):
                    before, last_link = last_link, link
                    if line_number == 1:
                        key_id = next(
                            i
                            for i, k in keys.items()
                            if _chain_link(before, line, k) == link
                        )
                        entry = registry.get(key_id)
                        if entry and entry.status == "retired":
                            boundary = entry.files.get(file.name)
                            if boundary is None:
                                raise LogIntegrityError(
                                    f"{file.name}: not in the files recorded when key {key_id} was retired"
                                )
                    if boundary and line_number == boundary[0] and link != boundary[1]:
                        raise LogIntegrityError(
                            f"{file.name}: line {line_number} differs from the retirement record of its key"
                        )
                    if boundary and line_number > boundary[0]:
                        beyond += 1
                        continue
                    if line_number <= skip_lines:
                        continue
                    try:
                        event = validate_agent_event(json.loads(line))
                    except (ValueError, TypeError):
                        scan.rejected += 1
                        continue
                    if (
                        entry
                        and entry.agent_id
                        and event["actor"]["id"] != entry.agent_id
                    ):
                        raise LogIntegrityError(
                            f"{file.name}: line {line_number} claims agent {event['actor']['id']}, "
                            f"but its key belongs to {entry.agent_id}"
                        )
                    if production and event["event_type"] == "agent.tool.invoked":
                        if event["evidence"].get("digest") not in approved_digests:
                            raise LogIntegrityError(
                                f"{file.name}: line {line_number} has an unapproved evidence key ID"
                            )
                    if event["event_type"] == "trace.span":
                        event["span"]["name"] = event["span"]["category"]
                    add_claim(
                        scan.claims,
                        event,
                        entry,
                        (line.decode("utf-8"), before, link, line_number),
                    )
                    scan.add(event, line_number)
                if boundary and line_number < boundary[0]:
                    raise LogIntegrityError(
                        f"{file.name}: ends before the last line recorded when its key was retired"
                    )
            except (LogIntegrityError, OSError) as exc:
                problems.append(str(exc).replace(file.name, label, 1))
                continue
            store.index_events(log_key, scan.rows())
            _merge_claims(claims, scan.claims, file_key)
            total += scan.total
            rejected += scan.rejected
            if beyond:
                problems.append(
                    f"{label}: {beyond} line(s) after the end recorded when its key was retired"
                )
            elif identity == log_identity(file, trust):
                store.save_checkpoints(
                    [
                        (
                            file_key,
                            identity,
                            scan.total,
                            scan.rejected,
                            now.isoformat(),
                            line_number,
                            last_link if line_number else "",
                        )
                    ]
                )
        save_claims(store.conn, claims)
        problems += conflicts(store.conn, claims)
        problems += [
            f"{file_label(log_key, Path(name))}: log file is missing and was not removed by retention"
            for name in store.missing_logs(log_key)
        ]
    return total, rejected, problems


class _FileScan:
    """What one file adds. Dropped whole when the file turns out to be damaged."""

    def __init__(self, store: DetectionStore, log_key: str, file_key: str):
        self.store, self.log_key, self.file_key = store, log_key, file_key
        self.total = self.rejected = 0
        self.claims: dict = {}
        self._batch: dict[str, tuple[dict, str, int]] = {}
        self._rows: dict[str, tuple[dict, str, int]] = {}

    def add(self, event: dict, line_number: int) -> None:
        self.total += 1
        self._batch.setdefault(event["event_id"], (event, self.file_key, line_number))
        if len(self._batch) == 500:
            self._flush()

    def _flush(self) -> None:
        for event_id in self.store.unindexed(self.log_key, list(self._batch)):
            self._rows.setdefault(event_id, self._batch[event_id])
        self._batch.clear()

    def rows(self) -> list[tuple[dict, str, int]]:
        self._flush()
        return list(self._rows.values())


def _merge_claims(claims: dict, found: dict, file_key: str) -> None:
    for key, claim in found.items():
        claim["log_file"] = file_key
        kept = claims.setdefault(key, claim)
        kept["first"] = min(kept["first"], claim["first"])
        kept["last"] = max(kept["last"], claim["last"])


def report_integrity(
    store: DetectionStore, log_path, problems: list[str], db, alerts: bool = True
) -> int:
    """Record each problem and queue one alert for it. Returns the number of new alerts."""
    incidents = [(_record_integrity_incident(store, log_path, p), p) for p in problems]
    return _alert_integrity(incidents, log_path, db) if alerts else 0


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


def _alert_integrity(incidents: list[tuple[str, str]], log_path, db) -> int:
    """One alert per integrity incident: what the file covers is unmonitored until someone looks."""
    from reporting.alert_outbox import enqueue_alert

    queued = 0
    for key, problem in incidents:
        queued += enqueue_alert(
            f"INTEGRITY-{key[:16]}",
            {
                "Severity": "High",
                "Executive Summary": f"Log integrity problem: {problem}. "
                "Evidence affected by it is not being used.",
                "Recommended Actions": [
                    "Preserve the file, find out who or what changed it, then move it aside and "
                    f"acknowledge it with python -m detection.run --log {log_path} --acknowledge-missing."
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
        "--index-only",
        action="store_true",
        help="Verify and index the log without running the detectors",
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
        s = run_detection(
            args.log,
            args.db,
            full_verify=args.full_verify,
            index_only=args.index_only,
        )
    except (ValueError, OSError) as exc:
        print(f"[DETECT] {exc}", file=sys.stderr)
        return 1
    print(
        f"[INDEX] {s['events_total']} events indexed; detectors not run"
        if args.index_only
        else f"[DETECT] {s['events_new']} new of {s['events_total']} events; "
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
