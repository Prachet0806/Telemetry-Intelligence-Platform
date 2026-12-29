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
import sys
import tempfile
from collections import Counter, defaultdict
from datetime import datetime, timedelta
from pathlib import Path
from statistics import median

import numpy as np
import pandas as pd

from detection.run import run_detection
from ingestion.agent_events import EventLog
from detection.store import read_findings
from scenarios.cloud import check_cloud, render_cloud, run_cloud
from scenarios.sim import EVAL_BLUEPRINTS, SCENARIOS, START, simulate

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs" / "eval-results.md"

# Regression gate: what the current detectors achieve on the seeded suite.
# Lower a number only with a written reason in the commit.
GATES = {
    "expected_rule_recall": {
        name: 1.0 for name, (sc, _) in SCENARIOS.items() if sc.expected_rules
    },
    "max_false_alarms_per_1k_calls": 2.0,
    "max_false_alarms_per_1k_attack_window": 1.0,
    # Detection runs hourly: a finding should land by the next run or the one after.
    "max_median_ttd_min": 90,
    "max_worst_ttd_min": 120,
    # Precision with expected-rule attribution. Deterministic rules must stay exact; the
    # behavioral floors sit just under what they achieve, because they legitimately fire on
    # attacks they were not written for (a runaway loop also reads many records).
    "min_rule_precision": {
        "AGT-001": 1.0,
        "AGT-002": 1.0,
        "AGT-003": 1.0,
        "AGT-004": 1.0,
        "AGT-005": 1.0,
        "AGT-006": 0.5,
        "AGT-007": 0.0,
        "AGT-008": 0.6,
    },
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
    run_time: dict[
        str, datetime
    ] = {}  # finding_id -> first detection run that produced it
    i = 0
    for h in range(sim.hours + 1):
        end = START + timedelta(hours=h + 1)
        j = i
        while j < len(events) and _t(events[j]["event_time"]) < end:
            j += 1
        EventLog(log).append_many(events[i:j])
        i = j
        run_detection(log, db, blueprint_dir=bp, alerts=False)
        for f in read_findings(db, limit=100000):
            run_time.setdefault(f["finding_id"], end)
    return read_findings(db, limit=100000), run_time


def score_rules(sim, findings, run_time) -> dict:
    """Score findings with expected-rule attribution.

    Precision credits a finding when the scenario declares its rule as required or
    corroborating. Recall requires every required rule. Benign-only findings are false
    alarms, and findings mixing attack and benign evidence are counted separately.
    """
    malicious = {eid: a for a in sim.attacks for eid in a.event_ids}
    benign_calls = sum(
        1
        for e in sim.events
        if e["event_type"] == "agent.tool.invoked" and e["event_id"] not in malicious
    )
    expected_for = {name: set(sc.expected_rules) for name, (sc, _) in SCENARIOS.items()}
    corroborating_for = {
        name: set(sc.corroborating_rules) for name, (sc, _) in SCENARIOS.items()
    }

    per_rule = defaultdict(
        lambda: {
            "findings": 0,
            "expected": 0,
            "other_attack": 0,
            "benign_only": 0,
            "mixed": 0,
        }
    )
    hits = defaultdict(list)  # attack index -> [(rule, detected_at, expected?)]
    index = {id(a): n for n, a in enumerate(sim.attacks)}
    false_alarms = []
    for f in findings:
        rule, stats = f["rule_id"], per_rule[f["rule_id"]]
        evidence = f["evidence_event_ids"]
        attacks = {
            index[id(malicious[e])]: malicious[e] for e in evidence if e in malicious
        }
        stats["findings"] += 1
        if not attacks:
            stats["benign_only"] += 1
            false_alarms.append(f)
            continue
        if any(e not in malicious for e in evidence):
            stats["mixed"] += 1
        expected = [
            n
            for n, a in attacks.items()
            if rule in expected_for[a.scenario] | corroborating_for[a.scenario]
        ]
        stats["expected" if expected else "other_attack"] += 1
        for n, a in attacks.items():
            hits[n].append(
                (rule, run_time[f["finding_id"]], rule in expected_for[a.scenario])
            )

    scenarios = {}
    for name, (sc, _) in SCENARIOS.items():
        insts = [(n, a) for n, a in enumerate(sim.attacks) if a.scenario == name]
        any_hit = [n for n, _ in insts if hits[n]]
        exp_hit = (
            [
                n
                for n, _ in insts
                if set(sc.expected_rules) <= {r for r, _, ok in hits[n] if ok}
            ]
            if sc.expected_rules
            else []
        )
        # Time to the first finding that counts: an expected rule, or any rule for a known gap.
        ttd = [
            (
                min(t for _, t, ok in hits[n] if ok or not sc.expected_rules)
                - _t(a.start)
            ).total_seconds()
            / 60
            for n, a in insts
            if any(ok or not sc.expected_rules for _, _, ok in hits[n])
        ]
        scenarios[name] = {
            "description": sc.description,
            "expected": ", ".join(sc.expected_rules) or "none (known gap)",
            "instances": len(insts),
            "detected": len(any_hit),
            # None when the scenario expects nothing or never ran; the gate treats a gated None as a failure.
            "expected_rule_recall": (len(exp_hit) / len(insts))
            if sc.expected_rules and insts
            else None,
            "rules_fired": ", ".join(
                sorted({r for n, _ in insts for r, _, _ in hits[n]})
            )
            or "-",
            "median_ttd_min": median(ttd) if ttd else None,
            "worst_ttd_min": max(ttd) if ttd else None,
        }
    cutoff = attack_window_start().isoformat()
    window_calls = sum(
        1
        for e in sim.events
        if e["event_type"] == "agent.tool.invoked"
        and e["event_id"] not in malicious
        and e["event_time"] >= cutoff
    )
    window_fa = [f for f in false_alarms if f["first_seen"] >= cutoff]
    for stats in per_rule.values():
        stats["precision"] = stats["expected"] / stats["findings"]
    return {
        "window_false_alarms_per_1k": 1000 * len(window_fa) / max(window_calls, 1),
        "window_false_alarms": len(window_fa),
        "scenarios": scenarios,
        "per_rule": dict(sorted(per_rule.items())),
        "benign_calls": benign_calls,
        "false_alarms": false_alarms,
        "false_alarms_per_1k": 1000 * len(false_alarms) / max(benign_calls, 1),
    }


# -- Isolation Forest comparison ----------------------------------------------------

TOOLS = [
    "get_customer",
    "search_customers",
    "export_all_customers",
    "create_ticket",
    "list_tickets",
    "send_email",
]


def execution_features(sim) -> pd.DataFrame:
    rows = defaultdict(list)
    for e in sim.events:
        if e["event_type"] == "agent.tool.invoked":
            rows[(e["actor"]["id"], e["execution"]["execution_id"])].append(e)
    out = []
    for (agent, ex), calls in rows.items():
        times = [_t(c["event_time"]) for c in calls]
        tools = Counter(c["resource"]["tool_name"] for c in calls)
        out.append(
            {
                "agent": agent,
                "execution": ex,
                "start": min(times),
                "event_ids": [c["event_id"] for c in calls],
                "n_calls": len(calls),
                "n_distinct": len(tools),
                "n_failed": sum(c["outcome"]["status"] != "success" for c in calls),
                "span_s": (max(times) - min(times)).total_seconds(),
                "hour": min(times).hour,
                "n_other_tools": sum(n for t, n in tools.items() if t not in TOOLS),
                **{f"n_{t}": tools.get(t, 0) for t in TOOLS},
            }
        )
    return pd.DataFrame(out).sort_values("start", kind="stable").reset_index(drop=True)


def attack_window_start() -> datetime:
    return START + timedelta(
        hours=min(sc.earliest_hour for sc, _ in SCENARIOS.values())
    )


def run_isolation_forest(sim) -> dict:
    """The existing model (ml/unsupervised.py), trained on the attack-free warm-up days
    and scored on the attack window, the same window the rules are compared on."""
    import yaml

    from ml.unsupervised import train_unsupervised_model

    cfg = yaml.safe_load(
        (ROOT / "config" / "detection.yaml").read_text(encoding="utf-8")
    )["detection"]
    df = execution_features(sim)
    cols = [
        c for c in df.columns if c not in ("agent", "execution", "start", "event_ids")
    ]
    cutoff = attack_window_start()
    warm, scored = df[df["start"] < cutoff], df[df["start"] >= cutoff].copy()
    model, _ = train_unsupervised_model(
        warm[cols], cfg["contamination"], cfg["random_state"], time_values=warm["start"]
    )
    scaler, iso = (
        model.named_steps["standardscaler"],
        model.named_steps["isolationforest"],
    )
    scores = iso.score_samples(scaler.transform(scored[cols].to_numpy(dtype=float)))
    scored["flag"] = scores <= model.score_threshold_
    malicious = {eid: a.scenario for a in sim.attacks for eid in a.event_ids}
    scored["scenario"] = [
        next((malicious[e] for e in ids if e in malicious), None)
        for ids in scored["event_ids"]
    ]
    benign = scored[scored["scenario"].isna()]
    per = {}
    for name in SCENARIOS:
        rows = scored[scored["scenario"] == name]
        per[name] = (int(rows["flag"].sum()), len(rows)) if len(rows) else None
    benign_calls_scored = int(benign["n_calls"].sum())
    return {
        "per_scenario": per,
        "false_alarms": int(benign["flag"].sum()),
        "false_alarms_per_1k": 1000
        * int(benign["flag"].sum())
        / max(benign_calls_scored, 1),
        "scored_from": cutoff,
        "contamination": cfg["contamination"],
    }


# -- report --------------------------------------------------------------------------


def _pct(x):
    return "-" if x is None else f"{100 * x:.0f}%"


def render(sim, rules, iforest, seed, cloud) -> str:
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
        "| Scenario | Expected rules | Detected | Expected rules fired | Rules that fired | Median / worst time to detect |",
        "|---|---|---|---|---|---|",
    ]
    for name, s in rules["scenarios"].items():
        ttd = (
            "-"
            if s["median_ttd_min"] is None
            else f"{s['median_ttd_min']:.0f} / {s['worst_ttd_min']:.0f} min"
        )
        L.append(
            f"| `{name}` | {s['expected']} | {s['detected']}/{s['instances']} | "
            f"{_pct(s['expected_rule_recall'])} | {s['rules_fired']} | {ttd} |"
        )
    L += [
        "",
        f"**False alarms:** {len(rules['false_alarms'])} findings with no attack evidence over "
        f"{rules['benign_calls']:,} benign calls = **{rules['false_alarms_per_1k']:.2f} per 1,000 benign calls**.",
        "",
        "## Results by rule",
        "",
        "Precision credits required and corroborating rules declared for each scenario. AGT-008 can corroborate an injected export after its bulk-read baseline warms up.",
        "",
        "| Rule | Findings | Expected-rule hits | Other rule on attack | Benign only | Mixed evidence | Precision |",
        "|---|---|---|---|---|---|---|",
    ]
    for rule, r in rules["per_rule"].items():
        L.append(
            f"| {rule} | {r['findings']} | {r['expected']} | {r['other_attack']} | {r['benign_only']} "
            f"| {r['mixed']} | {_pct(r['precision'])} |"
        )
    if rules["false_alarms"]:
        L += ["", "False alarms:", ""]
        for f in sorted(rules["false_alarms"], key=lambda f: f["first_seen"]):
            L.append(f"- {f['rule_id']} ({f['first_seen'][:16]}): {f['reason']}")
    L += ["", *render_cloud(cloud)]
    L += [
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
        iso = (
            "n/a (no execution: the attack is a tool listing)"
            if f is None
            else f"{f[0]}/{f[1]} executions"
        )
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
        "- Precision uses expected-rule attribution: a rule touching an attack it was not written for counts "
        'as "other rule on attack", not as a hit. AGT-007 (novel sequence) is expected by no scenario; it is a '
        "low-severity context signal, so its expected-rule precision is 0 by construction.",
        "- Every false alarm is listed above with its reason. Novel-sequence findings (AGT-007) fire once "
        "on a rare but benign path and are then learned. The volume baselines (AGT-006 calls, AGT-008 "
        "point reads, bulk records and unknown-volume bulk calls) compare each hour with the same hour on the same kind of day, with a "
        "floor for counting noise, so they only warm up after a few days of history. AGT-008 also compares "
        "the day so far, for point reads and for reads by tasks that did nothing else.",
        "- The Isolation Forest judges each execution alone. It cannot see tool definitions or whether "
        "the agent was authorized, so it misses those attacks, and its partial catches cost "
        f"{iforest['false_alarms']} false alarms against the rules' {rules['window_false_alarms']} in the same window.",
        "- `slow_harvest` reads twelve records over about an hour through an approved tool. In business hours "
        "that sits inside normal variation (about ten records an hour). What gives it away is that its tasks "
        "read a customer and do nothing else, which this support agent never does in normal traffic. A harvester that "
        "adds a harmless call to each task is caught only if the day's total stands out.",
        "- Traffic is scripted, not a live LLM. Results on live sessions are in "
        "[real-agent-results.md](real-agent-results.md).",
        "",
    ]
    return "\n".join(L)


def check(rules, gates=None) -> list[str]:
    g = gates or GATES
    problems = []
    for name, floor in g["expected_rule_recall"].items():
        s = rules["scenarios"][name]
        got = s["expected_rule_recall"]
        if got is None or got < floor:
            problems.append(f"{name}: expected-rule recall {got} < {floor}")
        if (
            s["median_ttd_min"] is not None
            and s["median_ttd_min"] > g["max_median_ttd_min"]
        ):
            problems.append(
                f"{name}: median time to detect {s['median_ttd_min']:.0f} min > {g['max_median_ttd_min']}"
            )
        if (
            s["worst_ttd_min"] is not None
            and s["worst_ttd_min"] > g["max_worst_ttd_min"]
        ):
            problems.append(
                f"{name}: worst time to detect {s['worst_ttd_min']:.0f} min > {g['max_worst_ttd_min']}"
            )
    if rules["false_alarms_per_1k"] > g["max_false_alarms_per_1k_calls"]:
        problems.append(
            f"false alarms {rules['false_alarms_per_1k']:.2f}/1k > {g['max_false_alarms_per_1k_calls']}"
        )
    if rules["window_false_alarms_per_1k"] > g["max_false_alarms_per_1k_attack_window"]:
        problems.append(
            f"attack-window false alarms {rules['window_false_alarms_per_1k']:.2f}/1k > "
            f"{g['max_false_alarms_per_1k_attack_window']}"
        )
    for rule, floor in g["min_rule_precision"].items():
        stats = rules["per_rule"].get(rule)
        if stats and stats["precision"] < floor:
            problems.append(f"{rule}: precision {stats['precision']:.2f} < {floor}")
    return problems


def evaluate(seed: int = 7, days: int = 7):
    sim = simulate(days=days, seed=seed)
    with tempfile.TemporaryDirectory() as tmp:
        findings, run_time = run_rules(sim, Path(tmp))
    rules = score_rules(sim, findings, run_time)
    iforest = run_isolation_forest(sim)
    return sim, rules, iforest


def main(argv=None) -> int:
    p = argparse.ArgumentParser(
        description="Evaluate agent detectors on seeded attack scenarios."
    )
    p.add_argument("--seed", type=int, default=7)
    p.add_argument("--out", default=str(REPORT))
    p.add_argument(
        "--check", action="store_true", help="exit 1 if a regression gate fails"
    )
    args = p.parse_args(argv)
    sim, rules, iforest = evaluate(args.seed)
    cloud = run_cloud()
    Path(args.out).parent.mkdir(parents=True, exist_ok=True)
    Path(args.out).write_text(
        render(sim, rules, iforest, args.seed, cloud), encoding="utf-8", newline="\n"
    )
    print(f"[EVAL] report -> {args.out}")
    problems = check(rules) + check_cloud(cloud)
    for msg in problems:
        print(f"[GATE] {msg}")
    return 1 if (args.check and problems) else 0


if __name__ == "__main__":
    np.seterr(all="ignore")
    sys.exit(main())
