"""M2: blueprints, the seven agent detectors, baselines and idempotent reruns."""

import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from detection.blueprints import load_blueprints, version_at
from detection.run import run_detection
from detection.store import DetectionStore
from ingestion.agent_events import EventLog, make_event

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
AGENT = "support-agent-01"


def call(tool, server="customer-db", t=0.0, status="success", agent=AGENT, ex="ex-1"):
    return make_event(
        "agent.tool.invoked",
        event_time=(T0 + timedelta(seconds=t)).isoformat(),
        agent_id=agent,
        server_id=server,
        session_id="sess",
        execution_id=ex,
        resource={"server_id": server, "tool_name": tool},
        outcome={"status": status, "duration_ms": 1.0, "error_code": None},
        evidence={"arguments_sha256": "0" * 64, "result_sha256": None},
    )


def listing(tools: dict, server="customer-db", t=0.0):
    return make_event(
        "mcp.tools.listed",
        event_time=(T0 + timedelta(seconds=t)).isoformat(),
        agent_id=AGENT,
        server_id=server,
        session_id="sess",
        execution_id="sess",
        resource={"server_id": server},
        tools=tools,
    )


def normal_execution(ex: str, t: float):
    return [
        call("get_customer", t=t, ex=ex),
        call("list_tickets", "ticketing", t=t + 1, ex=ex),
        call("create_ticket", "ticketing", t=t + 2, ex=ex),
    ]


class Env:
    def __init__(self, tmp_path: Path, blueprint_yaml: str | None = None):
        self.log = tmp_path / "events.jsonl"
        self.db = tmp_path / "det.db"
        self.bp_dir = None
        if blueprint_yaml is not None:
            self.bp_dir = tmp_path / "bp"
            self.bp_dir.mkdir()
            (self.bp_dir / "a.yaml").write_text(blueprint_yaml, encoding="utf-8")

    def run(self, events):
        log = EventLog(self.log)
        for e in events:
            log.append(e)
        kwargs = {"blueprint_dir": self.bp_dir} if self.bp_dir else {}
        return run_detection(self.log, self.db, **kwargs)

    def findings(self, rule=None):
        store = DetectionStore(self.db)
        try:
            return [f for f in store.findings() if rule is None or f["rule_id"] == rule]
        finally:
            store.close()


# -- blueprints -------------------------------------------------------------------


def test_blueprint_version_is_resolved_by_event_time(tmp_path):
    (tmp_path / "a.yaml").write_text(
        """
agent_id: a
versions:
  - {version: 2, effective_from: "2026-12-01T10:00:00Z", approved_tools: {s: [x, y]}}
  - {version: 1, effective_from: "2026-01-01T00:00:00Z", approved_tools: {s: [x]}}
""",
        encoding="utf-8",
    )
    bps = load_blueprints(tmp_path)
    assert version_at(bps, "a", T0).version == "1"
    assert version_at(bps, "a", T0 + timedelta(hours=2)).version == "2"
    assert version_at(bps, "a", datetime(2025, 1, 1, tzinfo=timezone.utc)) is None


@pytest.mark.parametrize(
    "body",
    [
        "agent_id: a\n",
        "agent_id: a\nversions: [{version: 1, approved_tools: {}}]\n",
        "agent_id: a\nversions: [{version: 1, effective_from: '2026-01-01', approved_tools: {s: [x]}}]\n",
        "agent_id: a\nversions: [{version: 1, effective_from: '2026-01-01T00:00:00Z', approved_tools: [x]}]\n",
    ],
)
def test_invalid_blueprints_raise(tmp_path, body):
    (tmp_path / "a.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(ValueError):
        load_blueprints(tmp_path)


def test_repo_blueprint_loads():
    assert AGENT in load_blueprints()


# -- normal traffic and idempotency -----------------------------------------------


def test_normal_traffic_has_no_findings_and_reruns_are_idempotent(tmp_path):
    env = Env(tmp_path)
    events = [e for i in range(5) for e in normal_execution(f"ex-{i}", i * 60)]
    assert env.run(events)["findings"] == 0
    again = run_detection(env.log, env.db)
    assert again["events_new"] == 0
    with sqlite3.connect(env.db) as c:
        assert c.execute("SELECT SUM(calls) FROM agent_rate_buckets").fetchone()[0] == 15
        assert c.execute("SELECT COUNT(*) FROM agent_executions").fetchone()[0] == 5


# -- deterministic ------------------------------------------------------------------


def test_agt001_unapproved_tool_and_unknown_agent(tmp_path):
    env = Env(tmp_path)
    env.run([call("export_all_customers", ex="ex-x"), call("export_all_customers", t=1, ex="ex-x"),
             call("get_customer", agent="rogue-agent", ex="ex-r")])
    f = {x["agent_id"]: x for x in env.findings("AGT-001")}
    assert f[AGENT]["severity"] == "high" and f[AGENT]["blueprint_version"] == "1"
    assert len(f[AGENT]["evidence_event_ids"]) == 2  # one finding per tool per execution
    assert "no blueprint" in f["rogue-agent"]["reason"]


def test_agt002_tool_definition_drift_keeps_first_hash_trusted(tmp_path):
    env = Env(tmp_path)
    env.run([listing({"get_customer": "a" * 64})])
    assert env.run([listing({"get_customer": "a" * 64}, t=10)])["findings"] == 0
    env.run([listing({"get_customer": "b" * 64}, t=20)])
    env.run([listing({"get_customer": "b" * 64}, t=30)])  # same drift seen again
    drift = env.findings("AGT-002")
    assert len(drift) == 1 and len(drift[0]["evidence_event_ids"]) == 2
    with sqlite3.connect(env.db) as c:
        assert c.execute("SELECT sha256 FROM agent_tool_definitions").fetchone()[0] == "a" * 64


def test_agt003_expired_and_revoked_delegation(tmp_path):
    env = Env(tmp_path, """
agent_id: support-agent-01
versions:
  - version: 1
    effective_from: "2026-01-01T00:00:00Z"
    delegation_expires: "2026-12-01T09:30:00Z"
    approved_tools: {customer-db: [get_customer]}
  - version: 2
    effective_from: "2026-12-01T10:00:00Z"
    revoked_at: "2026-12-01T10:30:00Z"
    approved_tools: {customer-db: [get_customer]}
""")
    env.run([
        call("get_customer", t=0, ex="ok"),             # v1, before expiry
        call("get_customer", t=40 * 60, ex="expired"),  # v1, after expiry
        call("get_customer", t=65 * 60, ex="ok2"),      # v2, before revocation
        call("get_customer", t=95 * 60, ex="revoked"),  # v2, after revocation
    ])
    got = {x["execution_ids"][0]: x for x in env.findings("AGT-003")}
    assert set(got) == {"expired", "revoked"}
    assert got["expired"]["blueprint_version"] == "1" and "expired" in got["expired"]["reason"]
    assert got["revoked"]["blueprint_version"] == "2" and "revoked" in got["revoked"]["reason"]


def test_agt004_failure_burst_extends_and_ignores_spread_failures(tmp_path):
    env = Env(tmp_path)
    burst = [call("get_customer", t=t, status="tool_error", ex=f"b{t}") for t in (0, 10, 20, 30)]
    spread = [call("get_customer", t=t, status="rpc_error", ex=f"s{t}") for t in (600, 900, 1200)]
    env.run(burst + spread)
    f = env.findings("AGT-004")
    assert len(f) == 1 and len(f[0]["evidence_event_ids"]) == 4


def test_agt005_read_then_external_write_same_execution_only(tmp_path):
    env = Env(tmp_path)
    env.run([
        call("get_customer", t=0, ex="exfil"),
        call("send_email", "ticketing", t=1, ex="exfil"),
        call("get_customer", t=2, ex="a"),
        call("send_email", "ticketing", t=3, ex="b"),
        call("get_customer", t=4, status="tool_error", ex="c"),
        call("send_email", "ticketing", t=5, ex="c"),
    ])
    f = env.findings("AGT-005")
    assert [x["execution_ids"] for x in f] == [["exfil"]]
    # send_email is also unapproved for this agent, everywhere it was called
    assert {x["execution_ids"][0] for x in env.findings("AGT-001")} == {"exfil", "b", "c"}


# -- behavioral -------------------------------------------------------------------


def _history(hours: int, per_hour: int = 5):
    return [
        call("get_customer", t=h * 3600 + i * 30, ex=f"h{h}-{i}")
        for h in range(hours)
        for i in range(per_hour)
    ]


def test_agt006_rate_spike_after_warmup_only(tmp_path):
    env = Env(tmp_path)
    env.run(_history(24))
    spike = [call("get_customer", t=30 * 3600 + i, ex=f"spike-{i}") for i in range(60)]
    env.run(spike)
    f = env.findings("AGT-006")
    assert len(f) == 1 and "60 calls" in f[0]["reason"] and f[0]["confidence"] == "medium"
    with sqlite3.connect(env.db) as c:  # the spike is not learned as normal
        assert c.execute("SELECT MAX(calls) FROM agent_rate_buckets").fetchone()[0] == 5


def test_agt006_silent_before_warmup(tmp_path):
    env = Env(tmp_path)
    env.run(_history(5))
    env.run([call("get_customer", t=30 * 3600 + i, ex=f"s-{i}") for i in range(60)])
    assert env.findings("AGT-006") == []


def test_agt007_novel_sequence_fires_once_then_is_learned(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    odd = [call("list_tickets", "ticketing", t=5000, ex="odd"), call("get_customer", t=5001, ex="odd")]
    env.run(odd)
    f = env.findings("AGT-007")
    assert len(f) == 1 and f[0]["severity"] == "low" and "list_tickets" in f[0]["reason"]
    store = DetectionStore(env.db)
    try:
        assert ("^", "ticketing:list_tickets") in store.bigrams(AGENT)
    finally:
        store.close()
    again = [call("list_tickets", "ticketing", t=6000, ex="odd2"), call("get_customer", t=6001, ex="odd2")]
    env.run(again)
    assert len(env.findings("AGT-007")) == 1


def test_high_severity_traffic_is_not_learned(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    env.run([call("get_customer", t=5000, ex="x"), call("export_all_customers", t=5001, ex="x")])
    store = DetectionStore(env.db)
    try:
        assert ("customer-db:get_customer", "customer-db:export_all_customers") not in store.bigrams(AGENT)
    finally:
        store.close()


def test_agt007_silent_before_warmup(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(3) for e in normal_execution(f"n{i}", i * 60)])
    env.run([call("list_tickets", "ticketing", t=5000, ex="odd")])
    assert env.findings("AGT-007") == []


def test_dashboard_reader_never_creates_the_database(tmp_path):
    from detection.store import read_findings

    missing = tmp_path / "none.db"
    assert read_findings(missing) == [] and not missing.exists()
    sqlite3.connect(tmp_path / "empty.db").close()  # exists, detection never ran
    assert read_findings(tmp_path / "empty.db") == []


@pytest.mark.parametrize(
    "body, needle",
    [
        ("call_rate: {bucket_minutes: 0}", "bucket_minutes"),
        ("denied_retry_burst: {min_failure: 3}", "min_failure"),
        ("call_rate: {z_threshold: high}", "z_threshold"),
        ("novel_sequence: {warmup_executions: 2.5}", "warmup_executions"),
        ("bursts: {}", "bursts"),
    ],
)
def test_bad_thresholds_fail_loudly(tmp_path, body, needle):
    """Audit #6: a zero bucket crashed every run; a typo silently used the default."""
    from detection.run import load_thresholds

    p = tmp_path / "t.yaml"
    p.write_text(body, encoding="utf-8")
    with pytest.raises(ValueError, match=needle):
        load_thresholds(p)


def test_repo_thresholds_are_valid():
    from detection.run import load_thresholds

    assert load_thresholds()["call_rate"]["bucket_minutes"] == 60
