# scripts/scheduler.py
"""Scheduled runner (#2): the pipeline, both detections, then correlation, every interval_hours.

Catch-up after downtime comes from the pipeline's watermark and detection's
processed-event marks, not from the scheduler: each run picks up where the last
committed one stopped. Runs are sequential, so they never overlap here.
"""

from __future__ import annotations

import subprocess
import sys
import time
from datetime import datetime, timezone
from pathlib import Path

import yaml

PROJECT_ROOT = Path(__file__).resolve().parents[1]
if str(PROJECT_ROOT) not in sys.path:  # run as a script, only scripts/ is on the path
    sys.path.insert(0, str(PROJECT_ROOT))
STEPS = {
    "pipeline": [sys.executable, str(PROJECT_ROOT / "scripts" / "run_pipeline.py")],
    "agent detection": [sys.executable, "-m", "detection.run"],
    "cloud detection": [sys.executable, "-m", "cloud_detection.run"],
    "correlation": [sys.executable, "-m", "correlation.run"],
}


def _cfg() -> dict:
    p = PROJECT_ROOT / "config" / "scheduler.yaml"
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return data.get("scheduler", {})


def run_once() -> int:
    """Run every step; one failing does not skip the others. Returns the first failure's exit code."""
    failed = {}
    for name, cmd in STEPS.items():
        r = subprocess.run(cmd, cwd=str(PROJECT_ROOT))
        if r.returncode:
            print(f"[SCHEDULER] {name} failed with exit code {r.returncode}")
            failed[name] = r.returncode
    if failed:
        _alert_failures(failed)
    return next(iter(failed.values()), 0)


def _alert_failures(failed: dict[str, int]) -> None:
    """One alert per step and day: while a step fails, what it covers may be unmonitored."""
    from reporting import alert_outbox, notifications

    day = datetime.now(timezone.utc).date().isoformat()
    for name, code in failed.items():
        key = f"STEP-{name.replace(' ', '-')}-{day}"
        brief = {
            "Severity": "High",
            "Executive Summary": f"Scheduled step '{name}' reported a problem (exit code {code}). "
            "What it covers may be unmonitored.",
            "Recommended Actions": [
                "Read the scheduler's output for the reason, then fix it and run the step again."
            ],
            "Confidence Level": "High",
            "Estimated Financial Exposure": "N/A (monitoring problem)",
            "Signal Summary": {"step": name, "exit_code": code},
        }
        try:
            alert_outbox.enqueue_alert(key, brief)
            alert_outbox.dispatch_pending()
        except (
            Exception
        ) as exc:  # the database may be what failed; the schedule must go on
            print(
                f"[SCHEDULER] alert for {name} not queued ({exc}); sending it directly"
            )
            try:
                notifications.send_severity_alert(brief, idempotency_key=key)
            except Exception as again:
                print(f"[SCHEDULER] alert for {name} not sent: {again}")


def main() -> int:
    from decision.config_validation import validate_configs

    validate_configs()
    cfg = _cfg()
    if not cfg.get("enabled", False):
        print("[SCHEDULER] disabled by config/scheduler.yaml")
        return 0
    interval = float(cfg["interval_hours"]) * 3600
    print(f"[SCHEDULER] every {interval / 3600:g}h")
    if cfg.get("run_on_start", True):
        run_once()
    while True:
        time.sleep(interval)
        run_once()


if __name__ == "__main__":
    raise SystemExit(main())
