"""Run agent detection over the proxy event log.

    python -m detection.run [--log data/agent_events] [--db data/history.db]

Only events not seen by an earlier run are evaluated, so reruns are idempotent.
Findings, baseline updates and the processed-event marks commit together.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import yaml

from detection.blueprints import (
    BLUEPRINT_DIR,
    TOOL_CLASSES_PATH,
    load_blueprints,
    load_tool_classes,
)
from detection.detectors import DETECTORS, Context, baseline_updates
from detection.incidents import alert_brief, correlate, incident_detail, mark_alerted
from detection.store import DetectionStore
from ingestion.agent_events import DEFAULT_EVENTS_PATH, load_agent_events, verify_log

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
    "sensitive_reads": {"z_threshold": (float, 0.1), "min_records": (int, 0)},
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
    tool_classes_path=TOOL_CLASSES_PATH,
    thresholds_path=THRESHOLDS_PATH,
    alerts: bool = True,
) -> dict:
    thresholds = load_thresholds(thresholds_path)
    blueprints = load_blueprints(blueprint_dir)
    tool_classes = load_tool_classes(tool_classes_path)
    events, rejected = load_agent_events(log_path)
    integrity = verify_log(
        log_path
    )  # tampering is reported on every run, never silently absorbed
    store = DetectionStore(db)
    try:
        fresh = store.unprocessed([e["event_id"] for e in events])
        # Stable: coarse clocks tie, and log order is the true order for ties.
        new = sorted(
            (e for e in events if e["event_id"] in fresh), key=lambda e: e["event_time"]
        )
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
        )
    finally:
        store.close()
    window = int((thresholds.get("incidents") or {}).get("window_minutes", 60))
    escalated = correlate(db, window)
    queued = _alert(escalated, db) if alerts else 0
    return {
        "events_total": len(events),
        "events_new": len(new),
        "rejected_lines": len(rejected),
        "integrity_problems": integrity,
        "findings": len(findings),
        "by_rule": dict(Counter(f.rule_id for f in findings)),
        "incidents_escalated": len(escalated),
        "alerts_queued": queued,
    }


def _audit(new: list[dict], findings, minutes: int) -> dict:
    """Which of this run's calls the baselines learned, and which findings kept the rest out."""
    calls = {e["event_id"] for e in new if e["event_type"] == "agent.tool.invoked"}
    exclusions = {
        f.finding_id: len(calls & set(f.evidence_event_ids))
        for f in findings
        if f.severity != "low"
    }
    excluded = calls & {
        i for f in findings if f.severity != "low" for i in f.evidence_event_ids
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
    from reporting.notifications import should_alert

    queued = 0
    for inc in escalated:
        detail = incident_detail(inc["incident_id"], db) or {"findings": []}
        brief = alert_brief(inc, sorted({f["rule_id"] for f in detail["findings"]}))
        if should_alert(
            brief["Severity"]
        ):  # below min_severity: stays unalerted, may escalate later
            queued += enqueue_alert(
                f"{inc['incident_id']}-{inc['severity']}", brief, db_path=db
            )
            mark_alerted(inc["incident_id"], inc["severity"], db)
    if queued:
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
    args = p.parse_args(argv)
    if args.reset_baselines:
        store = DetectionStore(args.db)
        try:
            print(
                f"[DETECT] baselines reset; now version {store.reset_baselines(args.reset_baselines)}"
            )
        finally:
            store.close()
        return 0
    s = run_detection(args.log, args.db)
    print(
        f"[DETECT] {s['events_new']} new of {s['events_total']} events; "
        f"{s['findings']} finding(s) {s['by_rule']}; "
        f"{s['incidents_escalated']} incident(s) new or escalated, {s['alerts_queued']} alert(s) queued"
    )
    for problem in s["integrity_problems"]:
        print(f"[INTEGRITY] {problem}")
    if s["rejected_lines"]:
        print(
            f"[WARN] {s['rejected_lines']} malformed log line(s) rejected; see load_agent_events"
        )
    return 0


if __name__ == "__main__":
    sys.exit(main())
