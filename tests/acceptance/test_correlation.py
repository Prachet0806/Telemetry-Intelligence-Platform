"""G5: joining findings, moving them, the rehearsal, and handing incidents over (contracts 4, 7,
10 and 12). Findings are written straight into the table; attribution has its own tests."""

import json
import threading
from contextlib import closing
from datetime import timedelta

import pytest

from correlation import run as correlation_run
from correlation.engine import Engine
from correlation.owner import set_owner
from correlation.owner import main as owner_main
from correlation.run import correlate_as, run_correlation
from detection.incidents import (
    incident_detail,
    list_incidents,
    set_severity,
    set_status,
)
from reporting.db import connect, open_database, table_names
from tests.test_detection import T0
from tests.test_incidents import _alert_config

A, B, ROLE = "agent:a", "agent:b", "aws-role:arn:aws:iam::111122223333:role/r"
SHADOW = {
    "correlation_runs",
    "shadow_state",
}  # plus shadow_*: all a rehearsal may write


class Desk:
    """A database with findings, and the incidents made from them."""

    def __init__(self, db):
        self.db, self.sent, self.conn = db, [], connect(db)

    def sql(self, query, args=()):
        with self.conn:
            cur = self.conn.execute(query, args)
            return cur.fetchall() if query.startswith("SELECT") else None

    def add(
        self,
        name,
        entity=A,
        severity="high",
        t=0,
        sessions=(),
        state="resolved",
        rule=None,
    ):
        """Names starting with "c" are cloud findings."""
        cloud = name.startswith("c")
        at = (T0 + timedelta(minutes=t)).isoformat()
        self.sql(
            "INSERT INTO findings(finding_id,domain,detector_id,detector_version,title,reason,"
            "severity,confidence,entity_id,principal_entity_id,event_time,last_event_time,"
            "detected_at,attribution_state,attributes,evidence_refs) "
            "VALUES(?,?,?,'1',?,'r',?,'high',?,?,?,?,?,?,?,'[]')",
            (
                *(
                    name,
                    "cloud" if cloud else "agent",
                    rule or ("CLD-002" if cloud else "AGT-001"),
                ),
                *(name, severity, entity, ROLE if cloud else "", at, at, at, state),
                json.dumps({"host_sessions": list(sessions)}),
            ),
        )

    def attribute(self, name, entity, sessions=(), state="resolved"):
        self.sql(
            "UPDATE findings SET entity_id=?,attributes=?,attribution_state=? WHERE finding_id=?",
            (entity, json.dumps({"host_sessions": list(sessions)}), state, name),
        )

    def retract(self, name):
        self.sql(
            "UPDATE findings SET retracted_at='2026-12-02' WHERE finding_id=?", (name,)
        )

    def run(self, times=1):
        for _ in range(times):
            stats = run_correlation(self.db)
        self.check()
        return stats

    def check(self):
        """A finding differs from its incident's entity only while its move is deferred."""
        assert (
            self.sql(
                "SELECT f.finding_id FROM findings f JOIN incident_findings m "
                "ON m.finding_id=f.finding_id JOIN incidents i ON i.incident_id=m.incident_id "
                "WHERE f.retracted_at IS NULL AND f.entity_id<>i.entity_id "
                "AND COALESCE(m.deferred_entity_id,'')<>f.entity_id"
            )
            == []
        )

    def member(self, name, columns="incident_id"):
        rows = self.sql(
            f"SELECT {columns} FROM incident_findings WHERE finding_id=?", (name,)
        )
        return (rows[0][0] if len(rows[0]) == 1 else rows[0]) if rows else None

    def incident(self, name_or_id, columns="status,severity"):
        key = name_or_id if name_or_id.startswith("INC-") else self.member(name_or_id)
        return self.sql(f"SELECT {columns} FROM incidents WHERE incident_id=?", (key,))[
            0
        ]

    def links(self):
        return self.sql(
            "SELECT from_id,to_id,kind,finding_id FROM incident_links ORDER BY created_at"
        )

    def dump(self, *skip):
        with self.conn:
            tables = {t for t in table_names(self.conn) if not t.startswith("sqlite_")}
        return {
            t: sorted(map(str, self.sql(f"SELECT * FROM {t}")))
            for t in tables - set(skip)
        }

    def shape(self, prefix=""):
        """Everything about the incidents except when it was written."""
        return [
            sorted(self.sql(f"SELECT {columns} FROM {prefix}{table}"), key=str)
            for table, columns in (
                ("incidents", "incident_id,entity_id,status,severity,title,first_seen,last_seen,alerted_severity,computed_severity"),
                ("incident_findings", "finding_id,incident_id,level,rationale,matched_finding_id,move_count,deferred_entity_id"),
                ("incident_history", "incident_id,old_status,new_status,actor,reason"),
                ("incident_links", "from_id,to_id,kind,finding_id"),
            )
        ]  # fmt: skip


@pytest.fixture
def desk(db, monkeypatch):
    d = Desk(db)
    _alert_config(monkeypatch, "Moderate")
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert",
        lambda brief, idempotency_key=None: (
            d.sent.append((idempotency_key, brief)) or True
        ),
    )
    set_owner("correlation", db)
    yield d
    d.conn.close()


# -- join levels -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "agent_sessions,cloud_sessions,state,level,rationale,severity",
    [
        (["H1"], ["H1"], "resolved", 1, "same_session", "critical"),
        (["H1"], ["H1"], "boundary_violation", 2, "boundary_violation", "critical"),
        ([], ["H1"], "resolved", 2, "no_known_session", "high"),
        (["H1"], [], "boundary_violation", 2, "exclusive_binding", "high"),
    ],
)
def test_join_levels(
    desk, agent_sessions, cloud_sessions, state, level, rationale, severity
):
    desk.add("a1", sessions=agent_sessions)
    desk.add("c1", t=5, sessions=cloud_sessions, state=state)
    desk.run()
    assert desk.member("c1", "incident_id,level,rationale,matched_finding_id") == (
        *(desk.member("a1"), level, rationale, "a1"),
    )
    assert desk.incident("a1")[1] == severity


@pytest.mark.parametrize("state", ["resolved", "boundary_violation"])
def test_another_session_never_joins(desk, state):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", sessions=["H2"], state=state)
    desk.run()
    assert desk.member("c1") != desk.member("a1")


def test_same_session_is_preferred_and_the_window_applies(desk):
    desk.add("a1", sessions=["H1"])
    desk.add("a2", t=90, sessions=[])  # nearer, but its session is unknown
    desk.add("c1", t=55, sessions=["H1"])
    desk.add("c2", t=300, sessions=["H1"], severity="medium")
    desk.run()
    assert desk.member("c1") == desk.member("a1") != desk.member("a2")
    assert desk.member("c2") not in (desk.member("a1"), desk.member("a2"))


@pytest.mark.parametrize("first,second", [("a1", "c1"), ("c1", "a1")])
@pytest.mark.parametrize("runs_between", [0, 1])
def test_attack_in_one_session_joins_however_far_apart(
    desk, first, second, runs_between
):
    desk.add(first, sessions=["H1"])
    if runs_between:
        desk.run()
    desk.add(second, t=600, sessions=["H1"])
    desk.run()
    assert desk.member("a1") == desk.member("c1")
    assert desk.incident("a1")[1] == "critical"
    assert desk.sent[-1][0] == f"{desk.member('a1')}-critical"


def test_attack_joins_an_older_incident_that_already_has_an_agent_finding(desk):
    desk.add("a1", sessions=["H1"], severity="medium")
    desk.add("c1", t=10, sessions=["H1"])
    desk.run()
    desk.add("a2", t=600, sessions=["H1"])
    desk.run()
    assert desk.member("a2") == desk.member("c1")
    assert desk.incident("c1")[1] == "critical"


@pytest.mark.parametrize("late", ["a1", "c1"])
def test_completing_an_attack_beats_a_nearer_incident(desk, late):
    """The nearer incident holds only a medium finding, so joining it would miss the attack."""
    early, near = ("c1", "a2") if late == "a1" else ("a1", "a2")
    desk.add(early, sessions=["H1"])
    desk.add(near, t=300, sessions=["H1"], severity="medium")
    desk.run()
    desk.add(late, t=310, sessions=["H1"])
    desk.run()
    assert desk.member(late) == desk.member(early) != desk.member(near)
    assert desk.incident(late)[1] == "critical"


def test_nearer_incident_of_the_session_is_preferred(desk):
    desk.add("a1", sessions=["H1"])
    desk.add("a2", t=600, sessions=["H1"])
    desk.add("c1", t=5, sessions=["H1"])
    desk.run()
    assert desk.member("c1") == desk.member("a1") != desk.member("a2")


@pytest.mark.parametrize(
    "extra",
    [
        {"rule": "CLD-004", "state": "boundary_violation"},
        {"sessions": ["H2"]},
        {"sessions": []},
    ],
)
def test_other_late_findings_get_their_own_incident_and_alert(desk, extra):
    desk.add("a1", sessions=["H1"])
    desk.run()
    desk.add("c1", **{"t": 600, "sessions": ["H1"], **extra})
    desk.run()
    assert desk.member("c1") != desk.member("a1") and len(desk.sent) == 2


@pytest.mark.parametrize("start,joins", [(-180, True), (-300, False)])
def test_finding_joins_when_any_part_of_it_is_in_the_window(desk, start, joins):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", t=start, sessions=["H1"], rule="CLD-004", state="boundary_violation")
    end = (T0 + timedelta(minutes=start + 150)).isoformat()
    desk.sql("UPDATE findings SET last_event_time=? WHERE finding_id='c1'", (end,))
    desk.run()
    assert (desk.member("c1") == desk.member("a1")) is joins


def test_principals_group_by_principal(desk):
    desk.add("c1", ROLE, state="pending")
    desk.add("c2", ROLE, t=10, state="pending")
    desk.add("c3", "aws-user:u", t=10, state="unresolved")
    desk.add("a1", t=10)
    desk.run()
    assert desk.member("c1") == desk.member("c2")
    assert len({desk.member(n) for n in ("c1", "c3", "a1")}) == 3
    (inc,) = list_incidents(desk.db, agent_id=ROLE)
    assert inc["agent_id"] == ROLE and inc["severity"] == "high"
    assert any("Cloud incident" in b["Executive Summary"] for _, b in desk.sent)


def test_level_is_worked_out_again_when_the_judgement_changes(desk):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", sessions=["H1"])
    desk.run()
    assert desk.incident("a1")[1] == "critical"
    desk.attribute("c1", A, ["H1"], "boundary_violation")
    desk.run()
    assert desk.member("c1", "level,rationale") == (2, "boundary_violation")
    desk.attribute("c1", A, [], "boundary_violation")  # its session is no longer proven
    desk.run(3)
    assert desk.member("c1", "level") == 2
    assert desk.incident("a1")[1] == "critical"  # it never falls by itself
    notes = "SELECT COUNT(*) FROM incident_history WHERE reason LIKE 'stays critical%'"
    assert desk.sql(notes) == [(1,)]


# -- severity and alerts -----------------------------------------------------------------------


def test_critical_needs_two_high_findings_in_one_session(desk):
    desk.add("a1", sessions=["H1"], severity="medium")
    desk.add("c1", sessions=["H1"])
    desk.run()
    assert desk.incident("a1")[1] == "high"
    desk.add("a2", sessions=["H2"], t=5)  # high, but another session
    desk.run()
    assert desk.member("a2") == desk.member("a1") and desk.incident("a1")[1] == "high"
    desk.add("a3", sessions=["H1"], t=6)
    desk.run(2)
    incident = desk.member("a1")
    assert desk.incident("a1") == ("open", "critical")
    assert [k for k, _ in desk.sent] == [f"{incident}-high", f"{incident}-critical"]
    reason = "SELECT reason FROM incident_history WHERE reason LIKE 'critical:%'"
    assert desk.sql(reason) == [("critical: AGT-001 and CLD-002 in session H1",)]


def test_unapproved_role_alone_is_not_critical(desk):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", sessions=["H1"], rule="CLD-004", state="boundary_violation")
    desk.run()
    assert desk.member("c1") == desk.member("a1") and desk.incident("a1")[1] == "high"


def test_severity_lowered_by_an_analyst_rises_only_for_something_new(desk):
    desk.add("a1", sessions=["H1"])
    desk.run()
    set_severity(desk.member("a1"), "low", "ana", "test", desk.db)
    desk.add("a2", t=5, sessions=["H1"])
    desk.run(2)
    assert desk.incident("a1")[1] == "low" and len(desk.sent) == 1
    desk.add("c1", t=6, sessions=["H1"])
    desk.run()
    assert desk.incident("a1")[1] == "critical" and len(desk.sent) == 2


# -- moves -------------------------------------------------------------------------------------


def test_back_and_forth_gives_a_new_incident_each_time(desk):
    desk.add("c1", ROLE, state="pending")
    desk.run()
    seen = [desk.member("c1")]
    for entity in (A, ROLE, A, ROLE):
        desk.attribute("c1", entity)
        desk.run(2)
        seen.append(desk.member("c1"))
        assert desk.incident(seen[-2])[0] == "resolved"
        assert desk.incident("c1", "status,entity_id") == ("open", entity)
    assert len(set(seen)) == 5 and desk.member("c1", "move_count") == 4
    assert [(a, b) for a, b, *_ in desk.links()] == list(zip(seen, seen[1:]))
    assert len(desk.sent) == 1  # the same finding at the same severity is not news
    assert incident_detail(seen[-1], desk.db)["findings"][0]["level"] is None


def test_one_of_three_findings_moves_to_an_existing_incident(desk):
    for n in ("c1", "c2", "c3"):
        desk.add(n, ROLE, state="pending")
    desk.add("a1", severity="medium", sessions=["H1"])
    desk.run()
    source, target = desk.member("c1"), desk.member("a1")
    desk.sent.clear()
    desk.attribute("c1", A, ["H1"])  # c1 opened the source incident
    desk.run(2)
    assert desk.member("c1", "incident_id,level") == (target, 1)
    assert desk.member("c2") == desk.member("c3") == source
    assert desk.incident(source)[0] == "open"
    ((key, brief),) = desk.sent  # the target went from medium to high
    assert (
        key == f"{target}-high" and f"moved from {source}" in brief["Executive Summary"]
    )


def test_triaged_incident_keeps_its_finding(desk):
    desk.add("c1", ROLE, state="pending")
    desk.run()
    source = desk.member("c1")
    set_status(source, "investigating", "ana", db=desk.db)
    desk.attribute("c1", A, ["H1"])
    desk.run(10)
    deferred = "incident_id,deferred_entity_id,move_count"
    assert desk.member("c1", deferred) == (source, A, 0) and desk.links() == []
    notes = "SELECT COUNT(*) FROM incident_history WHERE reason LIKE 'move deferred%'"
    assert desk.sql(notes) == [(1,)]
    desk.add("a1", sessions=["H1"])  # the agent's incident opens later
    desk.run(10)
    assert desk.links() == [(source, desk.member("a1"), "related_to", "c1")]
    assert desk.incident("a1")[1] == "high"  # a deferred finding can't raise it
    desk.attribute("c1", B)
    desk.run(3)
    assert desk.member("c1", deferred) == (source, B, 0) and desk.sql(notes) == [(2,)]
    desk.attribute("c1", ROLE, state="unresolved")
    desk.run(3)
    assert desk.member("c1", deferred) == (source, None, 0) and desk.sql(notes) == [
        (2,)
    ]


@pytest.mark.parametrize("triaged", [False, True])
def test_finding_that_loses_its_agent(desk, triaged):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", sessions=["H1"])
    desk.run()
    incident = desk.member("a1")
    outbox = "SELECT run_id FROM alert_outbox ORDER BY run_id"
    alerts = desk.sql(outbox)
    if triaged:
        set_status(incident, "investigating", "ana", db=desk.db)
    desk.attribute("c1", ROLE, state="unresolved")
    desk.run(2)
    if triaged:
        assert desk.member("c1", "incident_id,level,rationale") == (
            *(incident, None, "attributed_elsewhere"),
        )
    else:
        assert desk.incident("c1", "entity_id")[0] == ROLE
    assert desk.member("a1") == incident and desk.incident("a1")[1] == "critical"
    assert desk.sql(outbox) == alerts


def test_retracted_findings_never_move_and_an_emptied_incident_is_resolved(desk):
    desk.add("c1", ROLE, state="unresolved")
    desk.add("c2", "aws-user:u", state="unresolved")
    desk.run()
    set_status(desk.member("c2"), "investigating", "ana", db=desk.db)
    for name in ("c1", "c2"):
        desk.retract(name)
        desk.attribute(name, A)
    desk.run(2)
    assert desk.incident("c1")[0] == "resolved" and desk.links() == []
    assert desk.incident("c2")[0] == "investigating"  # a person is on it
    detail = incident_detail(desk.member("c1"), desk.db)
    assert detail["history"][-1]["reason"] == "all findings retracted"


def test_restored_finding_reopens_its_incident_with_a_new_alert(desk):
    desk.add("c1", ROLE)
    desk.run()
    incident = desk.member("c1")
    desk.retract("c1")
    desk.run()
    desk.sql("UPDATE findings SET retracted_at=NULL,detected_at='2099-01-01'")
    desk.run()
    assert desk.incident(incident)[0] == "open"
    keys = [k for k, _ in desk.sent]
    assert len(keys) == 2 and keys[1].startswith(f"{incident}-") and keys[1] != keys[0]


# -- the rehearsal ------------------------------------------------------------------------------


def busy(desk):
    """Findings of every kind; then attributions change, so that a run moves and defers."""
    desk.add("a1", sessions=["H1"])
    desk.add("c1", ROLE, state="pending")
    desk.add("c2", ROLE, t=300, state="pending")
    desk.add("c3", sessions=["H1"], t=3)
    desk.add("c4", "aws-user:u")
    yield
    set_status(desk.member("c2"), "investigating", "ana", db=desk.db)
    desk.attribute("c1", A, ["H1"])
    desk.attribute("c2", A, ["H1"])
    desk.retract("c4")
    desk.add("a2", B, t=20)


def test_rehearsal_changes_no_production_table(desk):
    story = busy(desk)
    next(story)
    desk.run()
    next(story, None)
    set_owner("detection", desk.db)
    shadow = {t for t in desk.dump() if t.startswith("shadow_")} | SHADOW
    before = desk.dump(*shadow)
    desk.sent.clear()
    for _ in range(3):
        assert run_correlation(desk.db)["mode"] == "shadow"
    assert desk.dump(*shadow) == before and desk.sent == []
    moved = "SELECT COUNT(*) FROM shadow_incident_links WHERE kind='re_attributed_to'"
    assert desk.sql(moved) == [(1,)]
    # the owner does the same from the same start, and queues the alerts that were rehearsed
    rehearsed = desk.shape("shadow_")
    keys = desk.sql("SELECT alert_key FROM shadow_alert_keys ORDER BY alert_key")
    set_owner("correlation", desk.db)
    desk.run()
    assert desk.shape() == rehearsed
    assert keys and sorted((k,) for k, _ in desk.sent) == keys


def test_correlation_never_writes_findings(desk):
    story = busy(desk)
    next(story)
    for _ in range(2):
        before = {
            t: desk.dump()[t] for t in ("findings", "finding_history", "cloud_sessions")
        }
        desk.run()
        after = desk.dump()
        assert all(after[t] == rows for t, rows in before.items())
        next(story, None)


def test_rehearsal_follows_what_people_do(desk):
    set_owner("detection", desk.db)
    desk.add("a1")
    desk.add("a2", B)
    correlate_as("detection", desk.db, window_minutes=60)
    run_correlation(desk.db)
    set_status(desk.member("a1"), "false_positive", "ana", "expected", desk.db)
    set_severity(desk.member("a2"), "low", "ana", "test", desk.db)
    for _ in range(2):
        correlate_as("detection", desk.db, window_minutes=60)
        run_correlation(desk.db)
    rows = "SELECT entity_id,status,severity FROM {} ORDER BY entity_id"
    production = desk.sql(rows.format("incidents"))
    assert production == [(A, "false_positive", "high"), (B, "open", "low")]
    assert desk.sql(rows.format("shadow_incidents")) == production


def test_rehearsal_repeats_triage_of_an_incident_it_had_not_seen(desk):
    set_owner("detection", desk.db)
    run_correlation(desk.db)
    desk.add("a1")
    desk.add("a2", B)
    correlate_as("detection", desk.db, window_minutes=60)
    set_status(desk.member("a1"), "false_positive", "ana", "expected", desk.db)
    set_severity(desk.member("a2"), "low", "ana", "test", desk.db)
    rows = (
        "SELECT entity_id,status,severity,alerted_severity FROM {} ORDER BY entity_id"
    )
    triage = "SELECT COUNT(*) FROM shadow_incident_history WHERE actor='ana'"
    for _ in range(2):
        run_correlation(desk.db)
        assert desk.sql(rows.format("shadow_incidents")) == [
            (A, "false_positive", "high", "high"),
            (B, "open", "low", "high"),
        ]
        assert desk.sql(triage) == [(2,)]  # once, however often it runs
    assert desk.sql(rows.format("incidents")) == desk.sql(
        rows.format("shadow_incidents")
    )
    # and it rehearsed the alerts that production sent
    keys = desk.sql("SELECT alert_key FROM shadow_alert_keys ORDER BY alert_key")
    assert keys == desk.sql("SELECT run_id FROM alert_outbox ORDER BY run_id")


def test_rehearsal_matches_production_on_the_agent_corpus(db, tmp_path, monkeypatch):
    from detection.run import run_detection
    from ingestion.agent_events import EventLog
    from scenarios.evaluate import EVAL_BLUEPRINTS
    from scenarios.sim import simulate

    monkeypatch.delenv("TIP_LOG_KEY_ID")  # the corpus has several agents in one log
    _alert_config(monkeypatch, "Moderate")
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert", lambda *a, **k: True
    )
    blueprints = tmp_path / "blueprints"
    blueprints.mkdir()
    for name, body in EVAL_BLUEPRINTS.items():
        (blueprints / name).write_text(body, encoding="utf-8")
    events = sorted(
        simulate(days=7, instances_per_scenario=1).events, key=lambda e: e["event_time"]
    )
    size = len(events) // 6 + 1
    for i in range(0, len(events), size):
        EventLog(tmp_path / "log").append_many(events[i : i + size])
        run_detection(tmp_path / "log", db, blueprint_dir=blueprints)
        run_correlation(db)
    desk = Desk(db)
    columns = {
        "incidents": "incident_id,entity_id,status,severity,title,first_seen,last_seen,alerted_severity",
        "incident_findings": "finding_id,incident_id",
    }
    for table, what in columns.items():
        rows = sorted(desk.sql(f"SELECT {what} FROM {table}"), key=str)
        assert len(rows) > 5
        assert sorted(desk.sql(f"SELECT {what} FROM shadow_{table}"), key=str) == rows
    queued = desk.sql("SELECT run_id FROM alert_outbox ORDER BY run_id")
    assert (
        desk.sql("SELECT alert_key FROM shadow_alert_keys ORDER BY alert_key") == queued
    )


# -- one consistent input -------------------------------------------------------------------------


def test_a_transition_is_seen_whole_or_not_at_all(desk, monkeypatch):
    """Attribution keeps committing while correlation runs; replaying an input repeats its result."""
    names = [f"c{i}" for i in range(20)]
    for n in names:
        desk.add(n, ROLE, state="pending")
    inputs, real = [], Engine._load

    def load(engine):
        real(engine)
        inputs.append(
            {(f["entity_id"], f["attribution_state"]) for f in engine.findings.values()}
        )

    monkeypatch.setattr(Engine, "_load", load)
    stop = threading.Event()

    def flip():
        i = 0
        while not stop.is_set():
            i += 1
            with closing(connect(desk.db)) as conn, conn:
                conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")
                for n in names:
                    conn.execute(
                        "UPDATE findings SET entity_id=?,attribution_state=? WHERE finding_id=?",
                        ((A, "resolved", n) if i % 2 else (ROLE, "pending", n)),
                    )
            stop.wait(0.005)

    thread = threading.Thread(target=flip)
    thread.start()
    try:
        for _ in range(25):
            run_correlation(desk.db)
    finally:
        stop.set()
        thread.join()
    assert len(inputs) == 25 and all(len(i) == 1 for i in inputs)


def test_same_input_from_the_same_state_gives_the_same_result(desk):
    story = busy(desk)
    next(story)
    desk.run()
    next(story, None)
    set_owner("detection", desk.db)
    results = []
    for _ in range(2):
        desk.sql("UPDATE shadow_state SET synced_history=NULL")
        run_correlation(desk.db)
        results.append(desk.shape("shadow_"))
    assert results[0] == results[1]
    digests = desk.sql(
        "SELECT input_sha256 FROM correlation_runs ORDER BY id DESC LIMIT 2"
    )
    assert digests[0] == digests[1]


def test_parallel_runs_move_a_finding_once(desk):
    desk.add("c1", ROLE, state="pending")
    desk.run()
    desk.attribute("c1", A)
    barrier, failures = threading.Barrier(4), []

    def one():
        barrier.wait()
        try:
            run_correlation(desk.db)
        except Exception as exc:
            failures.append(exc)

    threads = [threading.Thread(target=one) for _ in range(4)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    desk.check()
    assert failures == [] and desk.member("c1", "move_count") == 1
    assert len(desk.links()) == 1 and desk.sql("SELECT COUNT(*) FROM incidents") == [
        (2,)
    ]


# -- who owns incidents ----------------------------------------------------------------------------


def test_switching_back_leaves_cloud_incidents_alone(desk):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", sessions=["H1"])
    desk.add("c2", ROLE, state="unresolved")
    desk.run()
    set_owner("detection", desk.db)
    mixed = desk.member("a1")
    before = desk.sql("SELECT * FROM incidents ORDER BY incident_id")
    desk.add("a2", t=10, sessions=["H1"])
    desk.sent.clear()
    correlate_as("detection", desk.db, window_minutes=60)
    assert desk.member("a2") != mixed  # that one waits for correlation
    now = desk.sql("SELECT * FROM incidents ORDER BY incident_id")
    assert [r for r in now if r in before] == before and len(now) == len(before) + 1
    assert [k for k, _ in desk.sent] == [f"{desk.member('a2')}-high"]
    set_owner("correlation", desk.db)
    desk.run(2)
    assert len(desk.sent) == 1


def test_only_the_owner_writes_when_both_run(desk):
    desk.add("a1")
    desk.add("c1", ROLE, state="unresolved")
    assert correlate_as("detection", desk.db, window_minutes=60)["mode"] == "skipped"
    assert desk.sql("SELECT COUNT(*) FROM incidents") == [(0,)] and desk.sent == []
    both = [
        threading.Thread(
            target=correlate_as, args=(who, desk.db), kwargs={"window_minutes": 60}
        )
        for who in ("detection", "correlation") * 2
    ]
    for t in both:
        t.start()
    for t in both:
        t.join()
    assert desk.sql("SELECT COUNT(*) FROM incidents") == [(2,)]
    assert sorted(k for k, _ in desk.sent) == sorted(
        f"{desk.member(n)}-high" for n in ("a1", "c1")
    )
    actors = desk.sql("SELECT DISTINCT actor FROM incident_history")
    assert actors == [("correlation",)]


@pytest.mark.parametrize(
    "point", ["incidents changed", "alert queued", "before commit"]
)
def test_killed_run_leaves_nothing_and_the_next_alerts_once(desk, monkeypatch, point):
    desk.add("a1", sessions=["H1"])
    desk.add("c1", sessions=["H1"])
    before = desk.dump()

    def killed(real):
        def run(*args, **kwargs):
            real(*args, **kwargs)
            raise KeyboardInterrupt

        return run

    with monkeypatch.context() as m:
        if point == "incidents changed":
            m.setattr(Engine, "_alert", killed(lambda engine: None))
        elif point == "alert queued":
            import correlation.engine as engine

            m.setattr(engine, "enqueue_alert", killed(engine.enqueue_alert))
        else:
            m.setattr(Engine, "run", killed(Engine.run))
        with pytest.raises(KeyboardInterrupt):
            run_correlation(desk.db)
    assert desk.dump() == before and desk.sent == []
    desk.run(2)
    assert [k for k, _ in desk.sent] == [f"{desk.member('a1')}-critical"]


def test_owner_switch_waits_for_the_run_in_progress(desk, monkeypatch):
    desk.add("a1")
    inside, go_on, real = threading.Event(), threading.Event(), Engine._alert

    def slow(engine):
        inside.set()
        assert go_on.wait(20)
        real(engine)

    monkeypatch.setattr(Engine, "_alert", slow)
    run = threading.Thread(target=run_correlation, args=(desk.db,))
    run.start()
    assert inside.wait(20)
    done = []

    def switch():
        set_owner("detection", desk.db)
        done.append(Desk(desk.db).sql("SELECT run_id FROM alert_outbox"))

    switcher = threading.Thread(target=switch)
    switcher.start()
    switcher.join(0.5)
    assert switcher.is_alive() and done == []
    go_on.set()
    run.join()
    switcher.join()
    assert done == [[(f"{desk.member('a1')}-high",)]]  # all of run A came first
    monkeypatch.setattr(Engine, "_alert", real)
    assert run_correlation(desk.db)["mode"] == "shadow"


def test_commands(desk, capsys):
    desk.add("a1")
    assert correlation_run.main(["--db", str(desk.db)]) == 0
    assert owner_main(["detection", "--db", str(desk.db)]) == 0
    assert owner_main(["--db", str(desk.db)]) == 0
    assert correlation_run.main(["--db", str(desk.db)]) == 0
    out = capsys.readouterr().out
    assert "correlation -> detection" in out and "[OWNER] detection" in out
    assert "rehearsal" in out
    with pytest.raises(ValueError, match="owner must be"):
        set_owner("nobody", desk.db)


def test_code_from_before_the_cutover_is_refused(desk, monkeypatch):
    """What G1 to G4 processes do on their next connection: they write nothing, create nothing."""
    from reporting import migrations

    monkeypatch.setattr(migrations, "MIGRATIONS", migrations.MIGRATIONS[:5])
    with pytest.raises(migrations.SchemaVersionError, match="update this installation"):
        connect(desk.db)
    with closing(open_database(desk.db)) as conn:
        assert "agent_incidents" not in table_names(conn)
