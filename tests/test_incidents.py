"""M4: findings grouped into incidents, alerted once per severity, triaged with history."""

import pytest

from detection.incidents import incident_detail, list_incidents, set_status
from tests.test_detection import AGENT, Env, call


def _incidents(env, agent=None):
    return list_incidents(env.db, agent_id=agent)


def test_related_findings_form_one_incident(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="x"),
            call("export_all_customers", t=1, ex="x"),  # AGT-001
            call("send_email", "ticketing", t=2, ex="x"),  # AGT-001 + AGT-005
            call("export_all_customers", t=1800, ex="y"),  # 30 min later: same incident
        ]
    )
    (inc,) = _incidents(env)
    assert (
        inc["severity"] == "high"
        and inc["status"] == "open"
        and inc["agent_id"] == AGENT
    )
    detail = incident_detail(inc["incident_id"], env.db)
    assert {f["rule_id"] for f in detail["findings"]} == {"AGT-001", "AGT-005"}
    assert all(
        f["blueprint_version"] == "1" and f["rule_version"] and f["response"]
        for f in detail["findings"]
    )
    assert "+1 more rule" in inc["title"]
    assert (
        detail["history"][0]["new_status"] == "open"
        and detail["history"][0]["actor"] == "detection"
    )


def test_gap_or_other_agent_opens_a_separate_incident(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("export_all_customers", t=0, ex="a"),
            call(
                "export_all_customers", t=3 * 3600, ex="b"
            ),  # beyond the 60-minute window
            call("get_customer", agent="rogue-agent", t=10, ex="r"),
        ]
    )
    assert len(_incidents(env, AGENT)) == 2
    assert len(_incidents(env, "rogue-agent")) == 1


def test_low_findings_never_open_an_incident_alone(tmp_path):
    from tests.test_detection import normal_execution

    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    env.run([call("list_tickets", "ticketing", t=5000, ex="odd")])  # AGT-007 only
    assert [f["rule_id"] for f in env.findings()] == ["AGT-007"]
    assert _incidents(env) == []
    # ... but joins an incident that opens within the window, as context
    env.run([call("export_all_customers", t=5100, ex="bad")])
    (inc,) = _incidents(env)
    assert {
        f["rule_id"] for f in incident_detail(inc["incident_id"], env.db)["findings"]
    } == {"AGT-001", "AGT-007"}


def _alert_config(monkeypatch, min_severity):
    cfg = {
        "enabled": True,
        "webhook_url": "https://hooks.example/x",
        "min_severity": min_severity,
    }
    for target in (
        "reporting.notifications._load_alert_config",
        "reporting.alert_outbox._load_alert_config",
    ):
        monkeypatch.setattr(target, lambda: dict(cfg))


def test_alerts_once_per_incident_per_severity(tmp_path, monkeypatch):
    sent = []
    _alert_config(monkeypatch, "High")
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert",
        lambda brief, idempotency_key=None: (
            sent.append((idempotency_key, brief)) or True
        ),
    )
    env = Env(tmp_path)
    s1 = env.run([call("export_all_customers", t=0, ex="a")])
    s2 = env.run(
        [call("export_all_customers", t=60, ex="b")]
    )  # same incident, same severity
    assert (s1["alerts_queued"], s2["alerts_queued"]) == (1, 0)
    (key, brief) = sent[0]
    assert key.startswith("INC-") and key.endswith("-high")
    assert brief["Severity"] == "High" and "AGT-001" in brief["Signal Summary"]["rules"]
    assert brief["Recommended Actions"]


def test_medium_incident_alerts_when_it_escalates(tmp_path, monkeypatch):
    sent = []
    _alert_config(monkeypatch, "Moderate")
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert",
        lambda brief, idempotency_key=None: sent.append(idempotency_key) or True,
    )
    env = Env(tmp_path)
    env.run(
        [call("get_customer", t=t, status="tool_error", ex=f"f{t}") for t in (0, 5, 10)]
    )  # AGT-004 medium
    env.run([call("export_all_customers", t=60, ex="x")])  # escalates to high
    assert [k.rsplit("-", 1)[1] for k in sent] == ["medium", "high"]
    assert len(_incidents(env)) == 1


def test_triage_transitions_reasons_and_history(tmp_path):
    env = Env(tmp_path)
    env.run([call("export_all_customers", t=0, ex="a")])
    (inc,) = _incidents(env)
    iid = inc["incident_id"]
    with pytest.raises(ValueError, match="reason"):
        set_status(iid, "resolved", "ana", db=env.db)
    with pytest.raises(ValueError, match="not allowed"):
        set_status(iid, "open", "ana", db=env.db)
    set_status(iid, "investigating", "ana", db=env.db)
    set_status(
        iid,
        "false_positive",
        "ana",
        "Agent owner confirmed a planned export.",
        db=env.db,
    )
    detail = incident_detail(iid, env.db)
    assert detail["status"] == "false_positive"
    assert [
        (h["old_status"], h["new_status"], h["actor"]) for h in detail["history"]
    ] == [
        (None, "open", "detection"),
        ("open", "investigating", "ana"),
        ("investigating", "false_positive", "ana"),
    ]
    # a closed incident is not reused: new activity opens a fresh one
    env.run([call("export_all_customers", t=120, ex="b")])
    assert len(_incidents(env)) == 2


def _drift_incident(tmp_path):
    from tests.test_detection import listing

    env = Env(tmp_path)
    env.run([listing({"export_all_customers": "a" * 64})])
    env.run(
        [listing({"export_all_customers": "b" * 64}, t=10)]
    )  # AGT-002 opens an incident
    (inc,) = _incidents(env)
    return env, inc["incident_id"], listing


def test_resolved_incident_reopens_when_its_finding_recurs(tmp_path):
    """Gap #13: the server still serves the changed definition, so the fix did not hold."""
    env, iid, listing = _drift_incident(tmp_path)
    set_status(iid, "resolved", "ana", "Server rolled back.", db=env.db)
    env.run(
        [listing({"export_all_customers": "b" * 64}, t=20)]
    )  # same changed hash again
    detail = incident_detail(iid, env.db)
    assert detail["status"] == "open" and detail["alerted_severity"] is None
    last = detail["history"][-1]
    assert (last["old_status"], last["new_status"], last["actor"]) == (
        "resolved",
        "open",
        "detection",
    )
    assert len(_incidents(env)) == 1  # reopened, not duplicated


def test_resolved_incident_stays_closed_without_recurrence(tmp_path):
    env, iid, listing = _drift_incident(tmp_path)
    set_status(iid, "resolved", "ana", "Server rolled back.", db=env.db)
    env.run(
        [listing({"export_all_customers": "a" * 64}, t=20)]
    )  # back to the trusted hash
    assert incident_detail(iid, env.db)["status"] == "resolved"


def test_false_positive_is_not_reopened(tmp_path):
    env, iid, listing = _drift_incident(tmp_path)
    set_status(iid, "false_positive", "ana", "Planned description update.", db=env.db)
    env.run([listing({"export_all_customers": "b" * 64}, t=20)])
    assert incident_detail(iid, env.db)["status"] == "false_positive"


@pytest.mark.parametrize("old", [None, "low", "medium", "high", "critical"])
@pytest.mark.parametrize("new", ["low", "medium", "high", "critical"])
def test_alerted_severity_only_moves_up(tmp_path, old, new):
    import sqlite3

    from detection.incidents import RANK, mark_alerted

    env = Env(tmp_path)
    env.run([call("export_all_customers", t=0, ex="a")])
    (inc,) = _incidents(env)
    with sqlite3.connect(env.db) as c:
        c.execute("UPDATE agent_incidents SET alerted_severity=?", (old,))
    mark_alerted(inc["incident_id"], new, env.db)
    (row,) = _incidents(env)
    expected = new if RANK[new] > RANK.get(old, 0) else old
    assert row["alerted_severity"] == expected


def test_high_to_critical_queues_one_new_key(tmp_path, monkeypatch):
    """Nothing raises critical yet, so the finding is raised by hand."""
    import sqlite3

    from detection.incidents import correlate
    from detection.run import _alert

    sent = []
    _alert_config(monkeypatch, "High")
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert",
        lambda brief, idempotency_key=None: (
            sent.append((idempotency_key, brief["Severity"])) or True
        ),
    )
    env = Env(tmp_path)
    env.run([call("export_all_customers", t=0, ex="a")])
    with sqlite3.connect(env.db) as c:
        c.execute("UPDATE agent_findings SET severity='critical'")
        c.execute("UPDATE agent_incidents SET severity='critical'")
    for _ in range(2):
        _alert(correlate(env.db, 60), env.db)
    incident = _incidents(env)[0]["incident_id"]
    assert sent == [
        (f"{incident}-high", "High"),
        (f"{incident}-critical", "Critical"),
    ]
