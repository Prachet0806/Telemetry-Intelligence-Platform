"""M3: the scenario harness is deterministic, its ground truth is clean, and scoring is right."""

from datetime import timedelta

import pytest

from ingestion.mcp_proxy import tool_fingerprint
from scenarios.evaluate import GATES, check, score_rules
from scenarios.sim import SCENARIOS, START, Simulation, AttackInstance, simulate


@pytest.fixture(scope="module")
def sim():
    return simulate()


def test_same_seed_same_traffic(sim):
    again = simulate()
    key = lambda e: (
        e["event_type"],
        e["event_time"],
        e["actor"]["id"],
        e.get("resource", {}).get("tool_name"),
    )  # noqa: E731
    assert [key(e) for e in sim.events] == [key(e) for e in again.events]
    assert [key(e) for e in simulate(seed=8).events] != [key(e) for e in sim.events]


def test_attacks_are_separated_and_labelled(sim):
    assert len(sim.attacks) == 3 * len(SCENARIOS)
    seen = set()
    starts = sorted(START.fromisoformat(a.start) for a in sim.attacks)
    for a in sim.attacks:
        assert a.event_ids, a.scenario
        assert not seen & set(a.event_ids)  # no event belongs to two attacks
        seen |= set(a.event_ids)
        sc = SCENARIOS[a.scenario][0]
        assert START.fromisoformat(a.start) >= START + timedelta(hours=sc.earliest_hour)
    # one attack per two-hour slot: no two attacks start in the same or adjacent hour
    hours = [int((s - START).total_seconds() // 3600) for s in starts]
    assert all(b - a >= 2 for a, b in zip(hours, hours[1:]))


def test_poisoned_listing_differs_from_the_real_tool(sim):
    import customer_db

    real = {t.name: tool_fingerprint(t.spec()) for t in customer_db.TOOLS}
    by_id = {e["event_id"]: e for e in sim.events}
    for a in (a for a in sim.attacks if a.scenario == "tool_poisoning"):
        (listing,) = [by_id[i] for i in a.event_ids]
        assert listing["event_type"] == "mcp.tools.listed"
        assert listing["tools"]["get_customer"] != real["get_customer"]
        assert listing["tools"]["search_customers"] == real["search_customers"]


def _f(fid, rule, evidence, first="2026-11-10T00:00:00+00:00"):
    return {
        "finding_id": fid,
        "rule_id": rule,
        "evidence_event_ids": evidence,
        "first_seen": first,
        "reason": "",
    }


def _sim(attacks, n_events=10):
    events = [
        {
            "event_type": "agent.tool.invoked",
            "event_id": f"e{i}",
            "event_time": "2026-11-10T00:00:00+00:00",
        }
        for i in range(n_events)
    ]
    return Simulation(events=events, attacks=attacks, hours=1)


_T = START.fromisoformat("2026-11-10T00:00:00+00:00")


def _score(attacks, findings, minutes_after=30):
    when = {
        f["finding_id"]: _T + timedelta(minutes=minutes_after - 30) for f in findings
    }
    return score_rules(_sim(attacks), findings, when)


def test_expected_rule_attribution():
    attacks = [
        AttackInstance("injected_export", "2026-11-09T23:30:00+00:00", ["e0", "e1"])
    ]
    r = _score(attacks, [_f("a", "AGT-001", ["e0"]), _f("b", "AGT-005", ["e0", "e1"])])
    s = r["scenarios"]["injected_export"]
    assert (
        s["detected"] == 1
        and s["expected_rule_recall"] == 1.0
        and s["median_ttd_min"] == 30
    )
    assert (
        r["per_rule"]["AGT-001"]["expected"] == 1
        and r["per_rule"]["AGT-001"]["precision"] == 1.0
    )
    assert r["false_alarms"] == [] and r["benign_calls"] == 8


def test_unrelated_detector_on_an_attack_is_not_a_hit():
    attacks = [
        AttackInstance("injected_export", "2026-11-09T23:30:00+00:00", ["e0", "e1"])
    ]
    r = _score(attacks, [_f("a", "AGT-007", ["e0"])])
    assert r["per_rule"]["AGT-007"] == {
        "findings": 1,
        "expected": 0,
        "other_attack": 1,
        "benign_only": 0,
        "mixed": 0,
        "precision": 0.0,
    }
    s = r["scenarios"]["injected_export"]
    assert (
        s["detected"] == 1
        and s["expected_rule_recall"] == 0.0
        and s["median_ttd_min"] is None
    )
    assert any("injected_export" in p for p in check(r))


def test_mixed_and_benign_only_findings():
    attacks = [AttackInstance("runaway_loop", "2026-11-09T23:30:00+00:00", ["e0"])]
    r = _score(
        attacks, [_f("a", "AGT-006", ["e0", "e5", "e6"]), _f("b", "AGT-006", ["e7"])]
    )
    st = r["per_rule"]["AGT-006"]
    assert (st["expected"], st["mixed"], st["benign_only"]) == (1, 1, 1)
    assert st["precision"] == 0.5 and [f["finding_id"] for f in r["false_alarms"]] == [
        "b"
    ]


def test_one_finding_across_two_attacks_counts_only_where_its_rule_is_expected():
    attacks = [
        AttackInstance("runaway_loop", "2026-11-09T23:30:00+00:00", ["e0"]),
        AttackInstance("bulk_harvest", "2026-11-09T23:40:00+00:00", ["e1"]),
    ]
    r = _score(attacks, [_f("a", "AGT-006", ["e0", "e1"])])
    assert r["scenarios"]["runaway_loop"]["expected_rule_recall"] == 1.0
    assert (
        r["scenarios"]["bulk_harvest"]["expected_rule_recall"] == 0.0
    )  # expects AGT-008, not AGT-006


def test_a_delayed_detector_fails_the_gate_even_if_it_catches_everything():
    attacks = [
        AttackInstance("injected_export", "2026-11-09T23:30:00+00:00", ["e0", "e1"])
    ]
    findings = [_f("a", "AGT-001", ["e0"]), _f("b", "AGT-005", ["e0", "e1"])]
    on_time, late = _score(attacks, findings, 30), _score(attacks, findings, 300)
    gates = {
        **GATES,
        "expected_rule_recall": {"injected_export": 1.0},
        "min_rule_precision": {},
        "max_false_alarms_per_1k_attack_window": 1e9,
    }
    assert check(on_time, gates) == []
    assert any("time to detect" in p for p in check(late, gates))


def test_isolation_forest_exposes_its_threshold():
    import numpy as np

    from ml.unsupervised import train_unsupervised_model

    model, _ = train_unsupervised_model(
        np.random.default_rng(0).normal(size=(50, 3)), 0.1
    )
    assert isinstance(model.score_threshold_, float)


def test_cloud_scenarios_give_exactly_the_expected_findings():
    from scenarios.cloud import check_cloud, render_cloud, run_cloud

    results = run_cloud()
    assert check_cloud(results) == []
    assert "| `normal_session` | none | none |" in render_cloud(results)
    results["iam_write"]["severity"] = "medium"
    assert len(check_cloud(results)) == 1
