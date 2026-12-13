"""M3: the scenario harness is deterministic, its ground truth is clean, and scoring is right."""

from datetime import timedelta

import pytest

from ingestion.mcp_proxy import tool_fingerprint
from scenarios.evaluate import check, score_rules
from scenarios.sim import SCENARIOS, START, Simulation, AttackInstance, simulate


@pytest.fixture(scope="module")
def sim():
    return simulate()


def test_same_seed_same_traffic(sim):
    again = simulate()
    key = lambda e: (e["event_type"], e["event_time"], e["actor"]["id"], e.get("resource", {}).get("tool_name"))  # noqa: E731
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
    return {"finding_id": fid, "rule_id": rule, "evidence_event_ids": evidence, "first_seen": first, "reason": ""}


def test_scoring_counts_true_and_false_positives():
    events = [{"event_type": "agent.tool.invoked", "event_id": f"e{i}", "event_time": "2026-11-10T00:00:00+00:00"}
              for i in range(10)]
    attacks = [AttackInstance("injected_export", "2026-11-09T23:30:00+00:00", ["e0", "e1"])]
    sim = Simulation(events=events, attacks=attacks, hours=1)
    findings = [_f("a", "AGT-001", ["e0"]), _f("b", "AGT-007", ["e5"])]
    when = {"a": START.fromisoformat("2026-11-10T00:00:00+00:00"), "b": START.fromisoformat("2026-11-10T00:00:00+00:00")}
    r = score_rules(sim, findings, when)
    s = r["scenarios"]["injected_export"]
    assert s["detected"] == 1 and s["expected_rule_recall"] == 0.0  # AGT-005 never fired
    assert s["median_ttd_min"] == 30
    assert r["per_rule"]["AGT-001"] == {"findings": 1, "tp": 1}
    assert len(r["false_alarms"]) == 1 and r["benign_calls"] == 8
    assert any("injected_export" in p for p in check(r))


def test_isolation_forest_exposes_its_threshold():
    import numpy as np

    from ml.unsupervised import train_unsupervised_model

    model, _ = train_unsupervised_model(np.random.default_rng(0).normal(size=(50, 3)), 0.1)
    assert isinstance(model.score_threshold_, float)
