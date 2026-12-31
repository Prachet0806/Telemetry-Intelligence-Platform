"""M2: blueprints, the seven agent detectors, baselines and idempotent reruns."""

import sqlite3
from contextlib import closing
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from detection.blueprints import load_blueprints, version_at
from detection.run import run_detection
from detection.store import DetectionStore
from ingestion.agent_events import EventLog, make_event

T0 = datetime(2026, 12, 1, 9, 0, tzinfo=timezone.utc)
AGENT = "support-agent-01"


def call(
    tool,
    server="customer-db",
    t=0.0,
    status="success",
    agent=AGENT,
    ex="ex-1",
    record=None,
    session="sess",
    host=None,
):
    e = make_event(
        "agent.tool.invoked",
        event_time=(T0 + timedelta(seconds=t)).isoformat(),
        agent_id=agent,
        server_id=server,
        session_id=session,
        execution_id=session
        if ex is None
        else ex,  # ex=None: the client sent no task context
        resource={"server_id": server, "tool_name": tool},
        outcome={"status": status, "duration_ms": 1.0, "error_code": None},
        evidence={
            "arguments_sha256": __import__("hashlib")
            .sha256(record.encode())
            .hexdigest()
            if record
            else "0" * 64,
            "result_sha256": None,
        },
    )
    e["execution"]["correlation"] = "session" if ex is None else "execution"
    if host:
        e["execution"]["host_session"] = host
    return e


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
        log.append_many(events)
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
schema_version: 1
owner: o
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
        "schema_version: 1\nowner: o\nagent_id: a\n",
        "schema_version: 1\nowner: o\nagent_id: a\nversions: [{version: 1, approved_tools: {}}]\n",
        "schema_version: 1\nowner: o\nagent_id: a\nversions: [{version: 1, effective_from: '2026-01-01', approved_tools: {s: [x]}}]\n",
        "schema_version: 1\nowner: o\nagent_id: a\nversions: [{version: 1, effective_from: '2026-01-01T00:00:00Z', approved_tools: [x]}]\n",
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
        assert (
            c.execute("SELECT SUM(calls) FROM agent_rate_buckets").fetchone()[0] == 15
        )
        assert c.execute("SELECT COUNT(*) FROM agent_executions").fetchone()[0] == 5


# -- deterministic ------------------------------------------------------------------


def test_agt001_unapproved_tool_and_unknown_agent(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("export_all_customers", ex="ex-x"),
            call("export_all_customers", t=1, ex="ex-x"),
            call("get_customer", agent="rogue-agent", ex="ex-r"),
        ]
    )
    f = {x["agent_id"]: x for x in env.findings("AGT-001")}
    assert f[AGENT]["severity"] == "high" and f[AGENT]["blueprint_version"] == "1"
    assert (
        len(f[AGENT]["evidence_event_ids"]) == 2
    )  # one finding per tool per execution
    assert "no blueprint" in f["rogue-agent"]["reason"]


def test_agt002_tool_definition_drift_keeps_first_hash_trusted(tmp_path):
    """Unpinned tools: trust on first use."""
    env = Env(tmp_path)
    env.run([listing({"export_all_customers": "a" * 64})])
    assert env.run([listing({"export_all_customers": "a" * 64}, t=10)])["findings"] == 0
    env.run([listing({"export_all_customers": "b" * 64}, t=20)])
    env.run(
        [listing({"export_all_customers": "b" * 64}, t=30)]
    )  # same drift seen again
    drift = env.findings("AGT-002")
    assert len(drift) == 1 and len(drift[0]["evidence_event_ids"]) == 2
    with sqlite3.connect(env.db) as c:
        assert (
            c.execute("SELECT sha256 FROM agent_tool_definitions").fetchone()[0]
            == "a" * 64
        )


def test_agt003_expired_and_revoked_delegation(tmp_path):
    env = Env(
        tmp_path,
        """
schema_version: 1
owner: o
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
""",
    )
    env.run(
        [
            call("get_customer", t=0, ex="ok"),  # v1, before expiry
            call("get_customer", t=40 * 60, ex="expired"),  # v1, after expiry
            call("get_customer", t=65 * 60, ex="ok2"),  # v2, before revocation
            call("get_customer", t=95 * 60, ex="revoked"),  # v2, after revocation
        ]
    )
    got = {x["execution_ids"][0]: x for x in env.findings("AGT-003")}
    assert set(got) == {"expired", "revoked"}
    assert (
        got["expired"]["blueprint_version"] == "1"
        and "expired" in got["expired"]["reason"]
    )
    assert (
        got["revoked"]["blueprint_version"] == "2"
        and "revoked" in got["revoked"]["reason"]
    )


def test_agt004_failure_burst_extends_and_ignores_spread_failures(tmp_path):
    env = Env(tmp_path)
    burst = [
        call("get_customer", t=t, status="tool_error", ex=f"b{t}")
        for t in (0, 10, 20, 30)
    ]
    spread = [
        call("get_customer", t=t, status="rpc_error", ex=f"s{t}")
        for t in (600, 900, 1200)
    ]
    env.run(burst + spread)
    f = env.findings("AGT-004")
    assert len(f) == 1 and len(f[0]["evidence_event_ids"]) == 4


def test_agt005_read_then_external_write_same_execution_only(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="exfil"),
            call("send_email", "ticketing", t=1, ex="exfil"),
            call("get_customer", t=2, ex="a"),
            call("send_email", "ticketing", t=3, ex="b"),
            call("get_customer", t=4, status="tool_error", ex="c"),
            call("send_email", "ticketing", t=5, ex="c"),
        ]
    )
    f = env.findings("AGT-005")
    same = [x for x in f if x["confidence"] == "high"]
    assert [x["execution_ids"] for x in same] == [["exfil"]]
    # writes in b and c follow reads in *other* executions of the same session: flagged, lower confidence
    cross = [x for x in f if "across executions" in x["title"]]
    assert len(cross) == 2 and {x["confidence"] for x in cross} == {"medium"}
    assert sorted(({"b", "c"} & set(x["execution_ids"])).pop() for x in cross) == [
        "b",
        "c",
    ]
    # send_email is also unapproved for this agent, everywhere it was called
    assert {x["execution_ids"][0] for x in env.findings("AGT-001")} == {
        "exfil",
        "b",
        "c",
    }


# -- behavioral -------------------------------------------------------------------


DAY = (
    86400  # T0 is Tuesday 09:00 UTC; days 0-3 are weekdays, 4-5 the weekend, 6 a Monday
)


def _history(days, per_hour: int = 5, tool="get_customer", distinct=False):
    """per_hour calls at 09:00 on each given day offset."""
    return [
        call(
            tool,
            t=d * DAY + i * 30,
            ex=f"h{d}-{i}",
            record=f"{d}-{i}" if distinct else None,
        )
        for d in days
        for i in range(per_hour)
    ]


def test_agt006_rate_spike_after_warmup_only(tmp_path):
    env = Env(tmp_path)
    env.run(_history(range(4)))  # Tue-Fri 09:00, 5 calls each
    env.run(
        [call("get_customer", t=6 * DAY + i, ex=f"spike-{i}") for i in range(60)]
    )  # Monday 09:00
    f = env.findings("AGT-006")
    assert (
        len(f) == 1
        and "60 calls" in f[0]["reason"]
        and "weekday 09:00" in f[0]["reason"]
    )
    assert f[0]["confidence"] == "medium"
    with sqlite3.connect(env.db) as c:  # the spike is not learned as normal
        assert c.execute("SELECT MAX(calls) FROM agent_rate_buckets").fetchone()[0] == 5


def test_agt006_silent_before_warmup(tmp_path):
    env = Env(tmp_path)
    env.run(_history(range(2)))
    env.run([call("get_customer", t=6 * DAY + i, ex=f"s-{i}") for i in range(60)])
    assert env.findings("AGT-006") == []


def test_agt006_compares_like_hours_only(tmp_path):
    """Gap #10: a busy morning is normal for mornings, even if nights are quiet."""
    env = Env(tmp_path)
    quiet_nights = [
        call("get_customer", t=d * DAY + 12 * 3600 + i, ex=f"n{d}-{i}")
        for d in range(4)
        for i in range(2)
    ]
    env.run(
        _history(range(4), per_hour=40) + quiet_nights
    )  # 40/h at 09:00, 2/h at 21:00
    env.run(
        [call("get_customer", t=6 * DAY + i * 20, ex=f"busy-{i}") for i in range(55)]
    )  # 55 at 09:00
    assert env.findings("AGT-006") == []
    env.run(
        [
            call("get_customer", t=6 * DAY + 12 * 3600 + i, ex=f"night-{i}")
            for i in range(55)
        ]
    )  # 55 at 21:00
    assert len(env.findings("AGT-006")) == 1


def test_agt008_many_distinct_records_with_approved_tools(tmp_path):
    """Gap #9: harvesting records through an approved tool is caught by records touched."""
    env = Env(tmp_path)
    env.run(_history(range(4), per_hour=5, distinct=True))
    env.run(
        [
            call("get_customer", t=6 * DAY + i * 60, ex=f"harvest-{i}", record=f"r{i}")
            for i in range(25)
        ]
    )
    (f,) = env.findings("AGT-008")
    assert (
        f["severity"] == "medium"
        and "25 records" in f["reason"]
        and len(f["evidence_event_ids"]) == 25
    )
    assert env.findings("AGT-001") == []  # every tool used was approved


def _workday(day, lookups=0, finished=4):
    """09:00 to 17:00: tasks that open a ticket about the customer, and tasks that only look."""
    out = []
    for h in range(8):
        for i in range(finished + lookups):
            t, ex = day * DAY + h * 3600 + i * 60, f"d{day}-{h}-{i}"
            out.append(call("get_customer", t=t, ex=ex, record=ex))
            if i < finished:
                out.append(call("create_ticket", "ticketing", t=t + 5, ex=ex))
    return out


def _hourly(env, events):
    for h in range(8):
        env.run([e for e in events if int(e["event_time"][11:13]) == 9 + h])


def test_agt008_two_records_an_hour_add_up_over_the_day(tmp_path):
    """No single hour stands out; a day of tasks that only read customers does."""
    env = Env(tmp_path)
    env.run([e for d in range(4) for e in _workday(d)])  # Tue-Fri
    _hourly(env, _workday(6, finished=6))  # a busier Monday, the work gets done
    assert env.findings("AGT-008") == []
    _hourly(env, _workday(7, lookups=2))
    (f,) = env.findings("AGT-008")  # one for the day, updated every hour
    assert "16 reads of sensitive records by tasks that did nothing else" in f["reason"]
    # from the hour it stood out, and no normal task
    assert set(f["execution_ids"]) == {
        f"d7-{h}-{i}" for h in range(4, 8) for i in (4, 5)
    }
    assert len(f["evidence_event_ids"]) == 8


def test_agt008_one_run_for_the_whole_day_learns_none_of_the_harvest(tmp_path):
    env = Env(tmp_path)
    env.run([e for d in range(4) for e in _workday(d)])
    env.run(_workday(7, lookups=2))
    (f,) = env.findings("AGT-008")
    assert len(f["evidence_event_ids"]) == 16
    with closing(sqlite3.connect(env.db)) as c:
        learned = "SELECT SUM(records) FROM agent_lookup_buckets WHERE bucket_start>'2026-12-08'"
        assert c.execute(learned).fetchone() == (0,)


def test_agt008_a_loop_does_not_hide_later_reads_from_the_evidence(tmp_path):
    env = Env(tmp_path)
    env.run([e for d in range(4) for e in _workday(d)])

    def hour(h, calls, records):
        return [
            call(
                "get_customer",
                t=7 * DAY + h * 3600 + i,
                ex=f"{h}-{i}",
                record=f"{h}-{i % records}",
            )
            for i in range(calls)
        ]

    late = hour(2, 3, 3)
    _hourly(env, hour(0, 8, 8) + hour(1, 260, 5) + late)  # the loop makes 260 calls
    (f,) = env.findings("AGT-008")
    assert {e["event_id"] for e in late} <= set(f["evidence_event_ids"])
    assert len(f["evidence_event_ids"]) == 5 + 3


@pytest.mark.parametrize("flagged", [False, True])
def test_agt008_a_task_that_did_other_work_in_an_earlier_run_is_not_a_lookup(
    tmp_path, flagged
):
    """The last tool of the earlier run is a sensitive read; the one before it was not."""
    env = Env(tmp_path)
    other = "delete_ticket" if flagged else "create_ticket"  # unapproved, or approved
    env.run(
        [
            call(other, "ticketing", t=0, ex="task"),
            call("get_customer", t=5, ex="task", record="a"),
        ]
    )
    assert bool(env.findings("AGT-001")) == flagged
    env.run([call("get_customer", t=3600, ex="task", record="b")])
    env.run([call("get_customer", t=7200, ex="task", record="c")])
    env.run([call("get_customer", t=7300, ex="only-reads", record="d")])
    with closing(sqlite3.connect(env.db)) as c:
        total = c.execute("SELECT SUM(records) FROM agent_lookup_buckets").fetchone()
    assert total == (1,)


def test_agt008_day_total_covers_clients_that_name_no_tasks(tmp_path):
    env = Env(tmp_path)

    def reads(day, per_hour):
        return [
            call(
                "get_customer", t=day * DAY + h * 3600 + i * 60, ex=None, record=f"{i}"
            )
            for h in range(8)
            for i in range(per_hour)
        ]

    env.run([e for d in range(4) for e in reads(d, 4)])
    _hourly(env, reads(6, 5))
    assert env.findings("AGT-008") == []
    _hourly(env, reads(7, 7))  # 56 in the day against 32: each hour is within its limit
    (f,) = env.findings("AGT-008")
    assert "reads of sensitive records on 2026-12-08" in f["reason"]


def test_agt008_agent_that_only_looks_things_up_is_normal(tmp_path):
    """Also right after an upgrade, when the days before it have no such count."""
    env = Env(tmp_path)
    env.run([e for d in range(4) for e in _workday(d, lookups=3, finished=0)])
    with closing(sqlite3.connect(env.db)) as c, c:
        c.execute("DELETE FROM agent_lookup_buckets WHERE bucket_start<'2026-12-04'")
    _hourly(env, _workday(6, lookups=3, finished=0))
    assert env.findings("AGT-008") == []


def test_agt008_counts_distinct_records_not_calls(tmp_path):
    env = Env(tmp_path)
    env.run(_history(range(4), per_hour=5, distinct=True))
    env.run(
        [
            call(
                "get_customer",
                t=6 * DAY + i * 60,
                ex=f"same-{i}",
                record="one-customer",
            )
            for i in range(25)
        ]
    )
    assert env.findings("AGT-008") == []


def test_agt007_novel_sequence_fires_once_then_is_learned(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    odd = [
        call("list_tickets", "ticketing", t=5000, ex="odd"),
        call("get_customer", t=5001, ex="odd"),
    ]
    env.run(odd)
    f = env.findings("AGT-007")
    assert (
        len(f) == 1 and f[0]["severity"] == "low" and "list_tickets" in f[0]["reason"]
    )
    store = DetectionStore(env.db)
    try:
        assert ("^", "ticketing:list_tickets") in store.bigrams(AGENT)
    finally:
        store.close()
    again = [
        call("list_tickets", "ticketing", t=6000, ex="odd2"),
        call("get_customer", t=6001, ex="odd2"),
    ]
    env.run(again)
    assert len(env.findings("AGT-007")) == 1


def test_high_severity_traffic_is_not_learned(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    env.run(
        [
            call("get_customer", t=5000, ex="x"),
            call("export_all_customers", t=5001, ex="x"),
        ]
    )
    store = DetectionStore(env.db)
    try:
        assert (
            "customer-db:get_customer",
            "customer-db:export_all_customers",
        ) not in store.bigrams(AGENT)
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
        ("failed_call_burst: {min_failure: 3}", "min_failure"),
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


_PINNED = """
schema_version: 1
owner: o
agent_id: support-agent-01
versions:
  - version: 3
    effective_from: "2026-01-01T00:00:00Z"
    approved_tools: {customer-db: [get_customer]}
    approval: {by: reviewer, at: "2026-01-01T00:00:00Z"}
    tool_hashes: {customer-db: {get_customer: "%s"}}
""" % ("a" * 64)


def test_agt002_pinned_hash_catches_a_server_poisoned_before_first_sight(tmp_path):
    """Gap #11: trust on first use would accept this listing; the pin does not."""
    env = Env(tmp_path, _PINNED)
    env.run([listing({"get_customer": "b" * 64, "search_customers": "c" * 64})])
    (f,) = env.findings("AGT-002")
    assert "pinned in blueprint v3" in f["reason"] and f["blueprint_version"] == "3"
    with sqlite3.connect(env.db) as c:  # the unpinned tool still learns its first hash
        assert c.execute(
            "SELECT tool FROM agent_tool_definitions WHERE sha256=?", ("c" * 64,)
        ).fetchone()


def test_agt002_matching_pin_is_quiet(tmp_path):
    env = Env(tmp_path, _PINNED)
    assert env.run([listing({"get_customer": "a" * 64})])["findings"] == 0


def test_bad_pin_format_is_rejected(tmp_path):
    (tmp_path / "a.yaml").write_text(
        _PINNED.replace("a" * 64, "not-a-hash"), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="tool_hashes"):
        load_blueprints(tmp_path)


def test_repo_pins_match_the_demo_servers():
    """If a demo tool definition changes, its pin must be updated (and re-reviewed) too."""
    import sys

    from detection.pin_tools import list_tools
    from ingestion.mcp_proxy import tool_fingerprint

    root = Path(__file__).resolve().parents[1]
    bp = load_blueprints()[AGENT][-1]
    for server, script in (
        ("customer-db", "customer_db.py"),
        ("ticketing", "ticketing.py"),
    ):
        live = {
            t["name"]: tool_fingerprint(t)
            for t in list_tools(
                [sys.executable, str(root / "demo" / "mcp_servers" / script)]
            )
        }
        assert bp.tool_hashes[server] == {t: live[t] for t in bp.tool_hashes[server]}
