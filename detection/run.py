"""Run agent detection over the proxy event log.

    python -m detection.run [--log data/agent_events.jsonl] [--db data/history.db]

Only events not seen by an earlier run are evaluated, so reruns are idempotent.
Findings, baseline updates and the processed-event marks commit together.
"""

from __future__ import annotations

import argparse
import sys
from collections import Counter
from pathlib import Path

import yaml

from detection.blueprints import BLUEPRINT_DIR, TOOL_CLASSES_PATH, load_blueprints, load_tool_classes
from detection.detectors import DETECTORS, Context, baseline_updates
from detection.store import DetectionStore
from ingestion.agent_events import DEFAULT_EVENTS_PATH, load_agent_events

THRESHOLDS_PATH = Path(__file__).resolve().parents[1] / "config" / "agent_detection.yaml"


def run_detection(
    log_path=DEFAULT_EVENTS_PATH,
    db=None,
    blueprint_dir=BLUEPRINT_DIR,
    tool_classes_path=TOOL_CLASSES_PATH,
    thresholds_path=THRESHOLDS_PATH,
) -> dict:
    thresholds = yaml.safe_load(Path(thresholds_path).read_text(encoding="utf-8")) or {}
    blueprints = load_blueprints(blueprint_dir)
    tool_classes = load_tool_classes(tool_classes_path)
    events, rejected = load_agent_events(log_path)
    store = DetectionStore(db)
    try:
        fresh = store.unprocessed([e["event_id"] for e in events])
        # Stable: coarse clocks tie, and log order is the true order for ties.
        new = sorted((e for e in events if e["event_id"] in fresh), key=lambda e: e["event_time"])
        ctx = Context(blueprints, tool_classes, store, thresholds)
        findings = [f for detect in DETECTORS for f in detect(new, ctx)]
        minutes = int((thresholds.get("call_rate") or {}).get("bucket_minutes", 60))
        rate, bigrams, execs, hashes = baseline_updates(new, findings, minutes)
        store.commit_run(new, findings, rate_counts=rate, bigrams=bigrams, executions=execs, tool_hashes=hashes)
    finally:
        store.close()
    return {
        "events_total": len(events),
        "events_new": len(new),
        "rejected_lines": len(rejected),
        "findings": len(findings),
        "by_rule": dict(Counter(f.rule_id for f in findings)),
    }


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Run agent-security detectors over the MCP proxy log.")
    p.add_argument("--log", default=str(DEFAULT_EVENTS_PATH))
    p.add_argument("--db", default=None, help="SQLite path (default: AI_TELEMETRY_DB_PATH or data/history.db)")
    args = p.parse_args(argv)
    s = run_detection(args.log, args.db)
    print(f"[DETECT] {s['events_new']} new of {s['events_total']} events; "
          f"{s['findings']} finding(s) {s['by_rule']}")
    if s["rejected_lines"]:
        print(f"[WARN] {s['rejected_lines']} malformed log line(s) rejected; see load_agent_events")
    return 0


if __name__ == "__main__":
    sys.exit(main())
