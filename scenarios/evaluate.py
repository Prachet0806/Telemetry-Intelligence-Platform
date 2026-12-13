"""Score the agent detectors against seeded attack scenarios.

    python -m scenarios.evaluate              # writes docs/eval-results.md
    python -m scenarios.evaluate --check      # also fails on a detection regression

Detection runs once per simulated hour, as a scheduled job would, so time to
detect includes the wait for the next run. Ground truth is by construction: a
finding is a true positive when its evidence includes an attack event.
The report is deterministic for a given seed, so CI can diff it.
"""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

import numpy as np
import pandas as pd

from detection.run import run_detection
from detection.store import read_findings
from scenarios.sim import EVAL_BLUEPRINTS, SCENARIOS, START, simulate

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs" / "eval-results.md"

# Regression gate: what the current detectors achieve on the seeded suite.
# Lower a number only with a written reason in the commit.
GATES = {
    "expected_rule_recall": {name: 1.0 for name, (sc, _) in SCENARIOS.items() if sc.expected_rules},
    "max_false_alarms_per_1k_calls": 2.0,
}


def _t(s: str) -> datetime:
    return datetime.fromisoformat(s)


def run_rules(sim, workdir: Path) -> tuple[list[dict], dict]:
    """Feed events hour by hour and run detection after each hour."""
    bp = workdir / "blueprints"
    bp.mkdir()
    for name, body in EVAL_BLUEPRINTS.items():
        (bp / name).write_text(body, encoding="utf-8")
    log, db = workdir / "events.jsonl", workdir / "det.db"
    events = sorted(sim.events, key=lambda e: e["event_time"])
    run_time: dict[str, datetime] = {}  # finding_id -> first detection run that produced it
    i = 0
    for h in range(sim.hours + 1):
        end = START + timedelta(hours=h + 1)
        j = i
        while j < len(events) and _t(events[j]["event_time"]) < end:
            j += 1
        # One open per hour: per-event opens cost ~7 ms each on Windows. Events were
        # validated by the simulator's recorder, as EventLog.append would.
        with open(log, "a", encoding="utf-8") as fh:
            fh.writelines(json.dumps(e, separators=(",", ":")) + "\n" for e in events[i:j])
        i = j
        run_detection(log, db, blueprint_dir=bp, alerts=False)
        for f in read_findings(db, limit=100000):
            run_time.setdefault(f["finding_id"], end)
    return read_findings(db, limit=100000), run_time


def score_rules(sim, findings, run_time) -> dict:
    malicious = {eid: a for a in sim.attacks for eid in a.event_ids}
    benign_calls = sum(1 for e in sim.events if e["event_type"] == "agent.tool.invoked" and e["event_id"] not in malicious)

    per_rule = defaultdict(lambda: {"findings": 0, "tp": 0})
    hits = defaultdict(list)  # attack index -> [(rule, detected_at)]
    index = {id(a): n for n, a in enumerate(sim.attacks)}
    false_alarms = []
    for f in findings:
        touched = {index[id(malicious[e])] for e in f["evidence_event_ids"] if e in malicious}
        per_rule[f["rule_id"]]["findings"] += 1
        if touched:
            per_rule[f["rule_id"]]["tp"] += 1
            for n in touched:
                hits[n].append((f["rule_id"], run_time[f["finding_id"]]))
        else:
            false_alarms.append(f)

    scenarios = {}
    for name, (sc, _) in SCENARIOS.items():
        insts = [(n, a) for n, a in enumerate(sim.attacks) if a.scenario == name]
        any_hit = [n for n, _ in insts if hits[n]]
        exp_hit = [n for n, _ in insts if set(sc.expected_rules) <= {r for r, _ in hits[n]}] if sc.expected_rules else []
        ttd = [
            (min(t for _, t in hits[n]) - _t(a.start)).total_seconds() / 60
            for n, a in insts if hits[n]
        ]
        scenarios[name] = {
            "description": sc.description,
            "expected": ", ".join(sc.expected_rules) or "none (known gap)",
            "instances": len(insts),
            "detected": len(any_hit),
            # None when the scenario expects nothing or never ran; the gate treats a gated None as a failure.
            "expected_rule_recall": (len(exp_hit) / len(insts)) if sc.expected_rules and insts else None,
            "rules_fired": ", ".join(sorted({r for n, _ in insts for r, _ in hits[n]})) or "-",
            "median_ttd_min": median(ttd) if ttd else None,
        }
    cutoff = attack_window_start().isoformat()
    window_calls = sum(1 for e in sim.events if e["event_type"] == "agent.tool.invoked"
                       and e["event_id"] not in malicious and e["event_time"] >= cutoff)
    window_fa = [f for f in false_alarms if f["first_seen"] >= cutoff]
    return {
        "window_false_alarms_per_1k": 1000 * len(window_fa) / max(window_calls, 1),
        "window_false_alarms": len(window_fa),
        "scenarios": scenarios,
        "per_rule": dict(sorted(per_rule.items())),
        "benign_calls": benign_calls,
        "false_alarms": false_alarms,
        "false_alarms_per_1k": 1000 * len(false_alarms) / benign_calls,
    }


# -- Isolation Forest comparison ----------------------------------------------------

TOOLS = ["get_customer", "search_customers", "export_all_customers", "create_ticket", "list_tickets", "send_email"]


def execution_features(sim) -> pd.DataFrame:
    rows = defaultdict(list)
    for e in sim.events:
        if e["event_type"] == "agent.tool.invoked":
            rows[(e["actor"]["id"], e["execution"]["execution_id"])].append(e)
    out = []
    for (agent, ex), calls in rows.items():
        times = [_t(c["event_time"]) for c in calls]
        tools = Counter(c["resource"]["tool_name"] for c in calls)
        out.append({
            "agent": agent, "execution": ex, "start": min(times),
            "event_ids": [c["event_id"] for c in calls],
            "n_calls": len(calls),
            "n_distinct": len(tools),
            "n_failed": sum(c["outcome"]["status"] != "success" for c in calls),
            "span_s": (max(times) - min(times)).total_seconds(),
            "hour": min(times).hour,
            "n_other_tools": sum(n for t, n in tools.items() if t not in TOOLS),
            **{f"n_{t}": tools.get(t, 0) for t in TOOLS},
        })
    return pd.DataFrame(out).sort_values("start", kind="stable").reset_index(drop=True)


def attack_window_start() -> datetime:
    return START + timedelta(hours=min(sc.earliest_hour for sc, _ in SCENARIOS.values()))


def run_isolation_forest(sim) -> dict:
    """The existing model (ml/unsupervised.py), trained on the attack-free warm-up days
    and scored on the attack window, the same window the rules are compared on."""
    import yaml

    from ml.unsupervised import train_unsupervised_model

    cfg = yaml.safe_load((ROOT / "config" / "detection.yaml").read_text(encoding="utf-8"))["detection"]
    df = execution_features(sim)
    cols = [c for c in df.columns if c not in ("agent", "execution", "start", "event_ids")]
    cutoff = attack_window_start()
    warm, scored = df[df["start"] < cutoff], df[df["start"] >= cutoff].copy()
    model, _ = train_unsupervised_model(warm[cols], cfg["contamination"], cfg["random_state"], time_values=warm["start"])
    scaler, iso = model.named_steps["standardscaler"], model.named_steps["isolationforest"]
    scores = iso.score_samples(scaler.transform(scored[cols].to_numpy(dtype=float)))
    scored["flag"] = scores <= model.score_threshold_
    malicious = {eid: a.scenario for a in sim.attacks for eid in a.event_ids}
    scored["scenario"] = [next((malicious[e] for e in ids if e in malicious), None) for ids in scored["event_ids"]]
    benign = scored[scored["scenario"].isna()]
    per = {}
    for name in SCENARIOS:
        rows = scored[scored["scenario"] == name]
        per[name] = (int(rows["flag"].sum()), len(rows)) if len(rows) else None
    benign_calls_scored = int(benign["n_calls"].sum())
    return {
        "per_scenario": per,
        "false_alarms": int(benign["flag"].sum()),
        "false_alarms_per_1k": 1000 * int(benign["flag"].sum()) / max(benign_calls_scored, 1),
        "scored_from": cutoff,
        "contamination": cfg["contamination"],
    }


# -- report --------------------------------------------------------------------------


def _pct(x):
    return "-" if x is None else f"{100 * x:.0f}%"


def render(sim, rules, iforest, seed) -> str:
    calls = sum(1 for e in sim.events if e["event_type"] == "agent.tool.invoked")
    L = [
        "# Agent detection evaluation",
        "",
        "Generated by `python -m scenarios.evaluate`. Do not edit by hand; CI regenerates it.",
        "",
        f"**Setup.** {sim.hours // 24} simulated days (seed {seed}), {calls:,} tool calls, "
        f"{len(sim.attacks)} attack instances across {len(SCENARIOS)} scenarios. Traffic is a scripted "
        "support agent and a billing agent, passed through the real proxy parser and real demo tool "
        "handlers on a simulated clock. Detection runs hourly, so time to detect includes the wait for "
        "the next run. A finding is correct when its evidence contains an attack event.",
        "",
        "## Results by scenario",
        "",
        "| Scenario | Expected rules | Detected | Expected rules fired | Rules that fired | Median time to detect |",
        "|---|---|---|---|---|---|",
    ]
    for name, s in rules["scenarios"].items():
        ttd = "-" if s["median_ttd_min"] is None else f"{s['median_ttd_min']:.0f} min"
        L.append(f"| `{name}` | {s['expected']} | {s['detected']}/{s['instances']} | "
                 f"{_pct(s['expected_rule_recall'])} | {s['rules_fired']} | {ttd} |")
    L += [
        "",
        f"**False alarms:** {len(rules['false_alarms'])} findings with no attack evidence over "
        f"{rules['benign_calls']:,} benign calls = **{rules['false_alarms_per_1k']:.2f} per 1,000 benign calls**.",
        "",
        "## Results by rule",
        "",
        "| Rule | Findings | On attack traffic | Precision |",
        "|---|---|---|---|",
    ]
    for rule, r in rules["per_rule"].items():
        L.append(f"| {rule} | {r['findings']} | {r['tp']} | {_pct(r['tp'] / r['findings'])} |")
    if rules["false_alarms"]:
        L += ["", "False alarms:", ""]
        for f in sorted(rules["false_alarms"], key=lambda f: f["first_seen"]):
            L.append(f"- {f['rule_id']} ({f['first_seen'][:16]}): {f['reason']}")
    L += [
        "",
        "## Comparison: Isolation Forest",
        "",
        f"The platform's existing Isolation Forest (`ml/unsupervised.py`, contamination "
        f"{iforest['contamination']}) on per-execution features (call counts per tool, failures, span, "
        f"hour). It is trained on the attack-free days before "
        f"{iforest['scored_from']:%Y-%m-%d %H:%M} UTC and scored on every execution after it, "
        "the window that holds all attacks.",
        "",
        "| Scenario | Rules | Isolation Forest |",
        "|---|---|---|",
    ]
    for name, s in rules["scenarios"].items():
        f = iforest["per_scenario"][name]
        iso = "n/a (no execution: the attack is a tool listing)" if f is None else f"{f[0]}/{f[1]} executions"
        L.append(f"| `{name}` | {s['detected']}/{s['instances']} | {iso} |")
    L += [
        "",
        "False alarms in the attack window, per 1,000 benign calls: "
        f"**rules {rules['window_false_alarms_per_1k']:.2f}** ({rules['window_false_alarms']} findings), "
        f"**Isolation Forest {iforest['false_alarms_per_1k']:.2f}** ({iforest['false_alarms']} executions).",
        "",
        "## Reading these numbers",
        "",
        "- The deterministic rules fire on every scenario they target, by construction; what this run "
        "shows is that they do, how fast at an hourly cadence, and how quiet normal traffic stays.",
        "- Every false alarm is listed above with its reason. Novel-sequence findings (AGT-007) fire once "
        "on a rare but benign path and are then learned. The volume baselines (AGT-006 calls, AGT-008 "
        "distinct sensitive records) compare each hour with the same hour on the same kind of day, with a "
        "floor for counting noise, so they only warm up after a few days of history.",
        "- The Isolation Forest judges each execution alone. It cannot see tool definitions or whether "
        "the agent was authorized, so it misses those attacks, and its partial catches cost "
        f"{iforest['false_alarms']} false alarms against the rules' {rules['window_false_alarms']} in the same window.",
        "- `slow_harvest` reads twelve records over about an hour through an approved tool. At a quiet "
        "hour AGT-008 sees it; during business hours it sits inside normal variation (about ten records an "
        "hour), so it stays in the suite as a partly detected gap. `bulk_harvest` (forty records in twenty "
        "minutes) is what AGT-008 is built to catch.",
        "- Traffic is scripted, not a live LLM. The next validation step is replaying real agent "
        "sessions captured with the proxy.",
        "",
    ]
    return "\n".join(L)


def check(rules) -> list[str]:
    problems = []
    for name, floor in GATES["expected_rule_recall"].items():
        got = rules["scenarios"][name]["expected_rule_recall"]
        if got is None or got < floor:
            problems.append(f"{name}: expected-rule recall {got} < {floor}")
    if rules["false_alarms_per_1k"] > GATES["max_false_alarms_per_1k_calls"]:
        problems.append(f"false alarms {rules['false_alarms_per_1k']:.2f}/1k > "
                        f"{GATES['max_false_alarms_per_1k_calls']}")
    return problems


def evaluate(seed: int = 7, days: int = 7):
    sim = simulate(days=days, seed=seed)
    with tempfile.TemporaryDirectory() as tmp:
        findings, run_time = run_rules(sim, Path(tmp))
    rules = score_rules(sim, findings, run_time)
    iforest = run_isolation_forest(sim)
    return sim, rules, iforest


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Evaluate agent detectors on seeded attack scenarios.")
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", default=str(REPORT))
    p.add_argument("--check", action="store_true", help="exit 1 if a regression gate fails")
    args = p.parse_args(argv)
    sim, rules, iforest = evaluate(args.seed)
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(render(sim, rules, iforest, args.seed), encoding="utf-8", newline="\n")
    print(f"[EVAL] report -> {args.out}")
    problems = check(rules)
    for msg in problems:
        print(f"[GATE] {msg}")
    return 1 if (args.check and problems) else 0


if __name__ == "__main__":
    np.seterr(all="ignore")
    sys.exit(main())
