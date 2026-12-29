"""G4: role bindings, attribution of AWS sessions, and the cloud rules (contracts 2 and 6)."""

from contextlib import closing
from datetime import datetime, timedelta, timezone

import pytest

from cloud_detection import run as cloud_run
from cloud_detection.bindings import Bindings
from cloud_detection.rules import evaluate
from detection.blueprints import load_blueprints
from correlation.owner import set_owner
from ingestion.agent_events import log_file_key
from ingestion.cloud_evidence import cloud_record
from ingestion.log_keys import LogKey
from reporting.db import connect
from tests.acceptance.world import (
    ACCOUNT,
    AGENT,
    BLUEPRINT,
    OTHER_ROLE,
    ROLE,
    World,
    cloudtrail,
    iam_write,
)
from tests.test_detection import T0

AGENT_ENTITY, ROLE_ENTITY = f"agent:{AGENT}", f"aws-role:{ROLE}"
SHARED = BLUEPRINT.replace("exclusive: true", "exclusive: false")
CHAINED = BLUEPRINT.replace("role_use: initial", "role_use: chained")


def admin_grant(**kw):
    """CLD-003, which fires whoever does it."""
    arn = "arn:aws:iam::aws:policy/AdministratorAccess"
    params = {"roleName": "r", "policyArn": arn}
    return cloudtrail(
        "AttachRolePolicy", source="iam.amazonaws.com", params=params, **kw
    )


@pytest.fixture
def world(tmp_path, db):
    return lambda blueprint=BLUEPRINT: World(
        tmp_path, "cloud_detection.run", blueprint, db
    )


def claim(w, agent=AGENT, h="H1"):
    w.execute(
        "INSERT INTO agent_sessions VALUES(?,?,'t','t','k','f',1,'l','','x')",
        (agent, h),
    )


def expire(w, *, indexer_runs=True):
    w.now += timedelta(hours=14)
    if indexer_runs:
        w.detect_agents()
    return w.detect_cloud()


def grant(w):
    """(state, entity, principal) of the CLD-003 finding."""
    ((state, entity, principal),) = w.rows(
        "SELECT attribution_state,entity_id,principal_entity_id FROM findings "
        "WHERE detector_id='CLD-003'"
    )
    return state, entity, principal


def everything_stored(w):
    return {
        t: sorted(map(str, w.rows(f"SELECT * FROM {t}")))
        for t in ("findings", "finding_history", "cloud_sessions")
    }


def change_blueprint(w, old, new):
    path = w.blueprints / "a.yaml"
    text = path.read_text(encoding="utf-8")
    assert old in text
    path.write_text(text.replace(old, new), encoding="utf-8")


# -- which state an event gets ---------------------------------------------------------------

STATES = {
    "mapped, bound": (BLUEPRINT, {}, "claim", "mapped", "resolved", AGENT_ENTITY, []),
    "mapped, not bound": (
        *(BLUEPRINT, {"role": OTHER_ROLE}, "claim", "mapped", "boundary_violation"),
        *(AGENT_ENTITY, ["role_not_bound"]),
    ),
    "mapped, wrong name": (
        *(
            BLUEPRINT,
            {"session_name": "other"},
            "claim",
            "mapped",
            "boundary_violation",
        ),
        *(AGENT_ENTITY, ["session_name_mismatch"]),
    ),
    "mapped, chained role": (
        *(CHAINED, {"session_name": "other"}, "claim", "mapped", "resolved"),
        *(AGENT_ENTITY, []),
    ),
    "none, exclusive": (
        *(BLUEPRINT, {"h": None}, None, "none", "boundary_violation"),
        *(AGENT_ENTITY, ["missing_source_identity"]),
    ),
    "none, shared": (SHARED, {"h": None}, None, "none", "unresolved", ROLE_ENTITY, []),
    "pending": (BLUEPRINT, {}, None, "pending", "pending", ROLE_ENTITY, []),
    "unmapped, exclusive": (
        *(BLUEPRINT, {}, "expire", "unmapped", "unresolved", ROLE_ENTITY),
        ["unmapped_at_expiry"],
    ),
    "unmapped, shared": (
        SHARED,
        {},
        "expire",
        "unmapped",
        "unresolved",
        ROLE_ENTITY,
        [],
    ),
    "unmapped, not bound": (
        *(BLUEPRINT, {"role": OTHER_ROLE}, "expire", "unmapped", "unresolved"),
        *(f"aws-role:{OTHER_ROLE}", []),
    ),
    "ambiguous": (
        BLUEPRINT,
        {},
        "claim twice",
        "ambiguous",
        "unresolved",
        ROLE_ENTITY,
        [],
    ),
}


@pytest.mark.parametrize("case", STATES)
def test_attribution_state(world, case):
    blueprint, event, then, mapping, state, entity, reasons = STATES[case]
    w = world(blueprint)
    w.ingest(admin_grant(**event))
    if then and then.startswith("claim"):
        claim(w)
    if then == "claim twice":
        claim(w, "another-agent")
    w.detect_cloud()
    if then == "expire":
        assert w.cld004() == []
        expire(w)
    assert w.rows("SELECT mapping_state FROM cloud_sessions") == [(mapping,)]
    assert grant(w) == (state, entity, f"aws-role:{event.get('role', ROLE)}")
    assert w.cld004() == reasons
    history = [("pending", "unresolved")] if then == "expire" else []
    query = (
        "SELECT h.old_value,h.new_value FROM finding_history h JOIN findings f "
        "ON f.finding_id=h.finding_id AND f.detector_id='CLD-003' "
        "WHERE h.field='attribution_state'"
    )
    assert w.rows(query) == history
    before = everything_stored(w)
    w.detect_cloud()  # again changes nothing, down to the timestamps
    assert everything_stored(w) == before


# -- what happens when an attribution changes --------------------------------------------------


def test_mapping_lost_and_regained(world):
    w = world()
    w.ingest(admin_grant(session_name="other"))
    claim(w)
    w.detect_cloud()
    assert w.cld004() == ["session_name_mismatch"]
    violation = "SELECT finding_id,retracted_at IS NULL FROM findings WHERE detector_id='CLD-004'"
    ((original, _),) = w.rows(violation)

    claim(w, "another-agent")  # mapped -> ambiguous
    w.detect_cloud()
    assert w.rows("SELECT mapping_state,agent_id FROM cloud_sessions") == [
        ("ambiguous", None)
    ]
    assert grant(w)[:2] == ("unresolved", ROLE_ENTITY) and w.cld004() == []

    w.execute("DELETE FROM agent_sessions WHERE agent_id='another-agent'")
    w.now += timedelta(hours=1)
    w.detect_cloud()  # ambiguous -> mapped: the same finding is back, detected again
    assert grant(w)[:2] == ("boundary_violation", AGENT_ENTITY)
    assert [tuple(map(bool, r[1:])) + r[:1] for r in w.rows(violation)] == [
        (True, original)
    ]
    assert w.rows(
        "SELECT detected_at FROM findings WHERE finding_id=?", (original,)
    ) == [(w.now.isoformat(),)]
    steps = "SELECT actor,old_value IS NULL FROM finding_history WHERE field='retracted_at' ORDER BY id"
    assert [(a, bool(b)) for a, b in w.rows(steps)] == [
        ("cloud_detection", True),
        ("cloud_detection", False),
    ]

    w.execute("DELETE FROM agent_sessions")  # mapped -> no mapping, with a new deadline
    w.detect_cloud()
    assert w.rows("SELECT mapping_state,agent_id,deadline FROM cloud_sessions") == [
        ("pending", None, (w.now + timedelta(hours=13)).isoformat())
    ]
    assert grant(w)[:2] == ("pending", ROLE_ENTITY) and w.cld004() == []
    expire(w)
    assert w.cld004() == ["unmapped_at_expiry"]


def test_late_mapping_replaces_the_expiry_finding(world):
    for role, reasons in ((ROLE, []), (OTHER_ROLE, ["role_not_bound"])):
        w = world(BLUEPRINT + BLUEPRINT.splitlines()[-1].replace(ROLE, OTHER_ROLE))
        w.execute("DELETE FROM findings")
        w.execute("DELETE FROM finding_history")
        w.execute("DELETE FROM agent_sessions")
        w.execute("DELETE FROM cloud_sessions")
        w.execute("DELETE FROM cloud_verified_events")
        w.ingest(admin_grant(role=role, n=1 if role == ROLE else 2))
        w.detect_cloud()
        expire(w)
        assert w.cld004() == ["unmapped_at_expiry"]
        if (
            reasons
        ):  # the mapping arrives together with an export that no longer binds the role
            change_blueprint(
                w, BLUEPRINT.splitlines()[-1].replace(ROLE, OTHER_ROLE), ""
            )
        claim(w)
        w.detect_cloud()  # no new CloudTrail events
        assert w.cld004() == reasons
        ((why,),) = w.rows(
            "SELECT retraction_reason FROM findings WHERE retracted_at IS NOT NULL"
        )
        if reasons:
            ((new,),) = w.rows(
                "SELECT finding_id FROM findings WHERE detector_id='CLD-004' AND retracted_at IS NULL"
            )
            assert why == f"replaced by {new} (role_not_bound)"
        else:
            assert why == "session is mapped"
        assert w.rows(
            "SELECT actor FROM finding_history WHERE field='retracted_at'"
        ) == [("cloud_detection",)]
        before = everything_stored(w)
        w.detect_cloud()
        assert everything_stored(w) == before
        (w.blueprints / "a.yaml").unlink()
        w.blueprints.rmdir()


def test_binding_that_changes_judges_each_event_by_its_own_version(world):
    w = world()
    claim(w)
    w.ingest(iam_write(t=60, n=1), iam_write(t=600, n=2))
    w.detect_cloud()
    assert w.cld004() == []
    middle = (T0 + timedelta(seconds=300)).isoformat()
    change_blueprint(
        w, "role_use: initial", f'role_use: initial, valid_until: "{middle}"'
    )
    states = (
        "SELECT attribution_state,blueprint_version FROM findings "
        "WHERE detector_id='CLD-002' ORDER BY event_time"
    )
    for _ in range(2):
        w.detect_cloud()
        assert w.cld004() == ["role_not_bound"]
        assert w.rows(states) == [("resolved", "1"), ("boundary_violation", None)]
    assert w.rows("SELECT COUNT(*) FROM cloud_sessions") == [(1,)]
    change_blueprint(w, f', valid_until: "{middle}"', "")
    w.detect_cloud()
    assert w.cld004() == [] and w.rows(states) == [("resolved", "1")] * 2


def test_shared_role_that_becomes_exclusive_is_judged_again(world):
    w = world(SHARED)
    w.ingest(admin_grant(h=None))
    w.detect_cloud()
    assert w.cld004() == [] and grant(w)[1] == ROLE_ENTITY
    change_blueprint(w, "exclusive: false", "exclusive: true")
    w.detect_cloud()
    assert w.cld004() == ["missing_source_identity"] and grant(w)[1] == AGENT_ENTITY


def test_session_past_the_horizon_is_final(world):
    w = world()
    claim(w)
    w.ingest(admin_grant())
    w.detect_cloud()
    before = everything_stored(w)
    w.execute("DELETE FROM agent_sessions")
    w.now += timedelta(days=366)
    assert w.detect_cloud()["sessions_judged"] == 0
    assert everything_stored(w) == before


def test_stalled_agent_indexer_expires_nothing(world):
    w = world()
    w.ingest(iam_write())
    w.detect_agents()
    w.detect_cloud()
    summary = expire(w, indexer_runs=False)
    assert w.cld004() == [] and summary["pending_sessions"] == 1
    assert summary["oldest_pending_hours"] == 14.0
    w.detect_agents()
    w.detect_cloud()
    assert w.cld004() == ["unmapped_at_expiry"]


def test_failed_agent_indexing_does_not_count_as_a_run(world):
    w = world()
    w.agent_attack()
    w.detect_agents()
    (file,) = w.agent_log.rglob("*.jsonl")
    file.write_bytes(file.read_bytes().replace(b"export_all", b"export_one"))
    w.execute(
        "UPDATE watermark SET last_event_time='before' WHERE source='agent_index'"
    )
    from detection.run import run_detection

    assert run_detection(w.agent_log, w.db, blueprint_dir=w.blueprints)[
        "integrity_problems"
    ]
    query = "SELECT last_event_time FROM watermark WHERE source='agent_index'"
    assert w.rows(query) == [("before",)]


# -- sessions ----------------------------------------------------------------------------------


def test_sessions_with_one_name_and_calls_with_another_key(world):
    w = world(SHARED)
    first, second = (
        admin_grant(session_name="other", n=1),
        admin_grant(session_name="other", n=2),
    )
    second["userIdentity"]["sessionContext"]["attributes"]["creationDate"] = (
        "2026-12-01T09:00:01Z"
    )
    by_service = cloudtrail(session_name="other", n=3)
    by_service["userIdentity"]["accessKeyId"] = "ASIAFORWARDED"
    w.ingest(first, second, by_service)
    claim(w)
    w.detect_cloud()
    assert w.rows("SELECT COUNT(*) FROM cloud_sessions") == [(2,)]
    counts = w.rows(
        "SELECT COUNT(DISTINCT session_instance),COUNT(*) FROM findings WHERE detector_id='CLD-004'"
    )
    assert counts == [(2, 2)]


def test_a_day_of_unidentified_events_gives_one_finding(world):
    w = world()
    records = [cloudtrail(h=None, n=n, t=n) for n in range(1, 1001)]
    for r in records:
        del r["userIdentity"]["sessionContext"]["attributes"]["creationDate"]
    w.ingest(*records[:500])
    w.detect_cloud()
    w.ingest(*records[500:])
    assert w.detect_cloud()["unidentified"] == 500
    expire(w)
    assert w.cld004() == ["missing_source_identity"]
    assert w.rows("SELECT COUNT(*) FROM cloud_sessions") == [(0,)]


def test_slow_deliveries_are_counted_and_still_analysed(world):
    w = world()
    w.ingest((iam_write(), "2026-12-01T09:30:00+00:00"))
    summary = w.detect_cloud()
    assert summary["slow_deliveries"] == 1 and summary["findings_new"] == 1


def test_agent_findings_are_copied_one_to_one_with_their_proven_sessions(world):
    w = world()
    w.session_start("H1")
    w.agent_attack("H1", t=30)
    w.agent_attack(None, t=9000)
    w.detect_agents()
    old = w.rows(
        "SELECT finding_id,rule_id,severity,'agent:'||agent_id,first_seen,last_seen,detected_at "
        "FROM agent_findings ORDER BY finding_id"
    )
    new = w.rows(
        "SELECT finding_id,detector_id,severity,entity_id,event_time,last_event_time,detected_at "
        "FROM findings ORDER BY finding_id"
    )
    assert old == new and len(old) >= 2
    sessions = {r[0] for r in w.rows("SELECT attributes FROM findings")}
    assert sessions == {'{"host_sessions": ["H1"]}', '{"host_sessions": []}'}


def test_kill_at_any_statement_leaves_the_old_state_or_the_new_one(
    tmp_path, monkeypatch
):
    """SQLite only: the transactions are the same code on both."""

    class Killed(BaseException):
        pass

    class Conn:
        def __init__(self, conn, left):
            self.conn, self.left = conn, left

        def _next(self):
            self.left -= 1
            if self.left < 0:
                raise Killed

        def execute(self, *a):
            self._next()
            return self.conn.execute(*a)

        def executemany(self, *a):
            self._next()
            return self.conn.executemany(*a)

        def __enter__(self):
            return self.conn.__enter__()

        def __exit__(self, *a):
            return self.conn.__exit__(*a)

        def close(self):
            self.conn.close()

    def stage(root):
        """Expired yesterday; now the mapping is here, and so is an event of another session."""
        root.mkdir()
        w = World(root, "cloud_detection.run")
        w.ingest(admin_grant(session_name="other"))
        w.detect_cloud()
        expire(w)
        claim(w)
        w.ingest(admin_grant(h=None, n=2))
        return w

    w = stage(tmp_path / "whole")
    old = [
        r[0]
        for r in w.rows("SELECT finding_id FROM findings WHERE retracted_at IS NULL")
    ]
    w.detect_cloud()
    want = everything_stored(w)
    real, kill_at, seen = cloud_run.connect, 0, set()
    w = stage(tmp_path / "killed")
    while True:
        monkeypatch.setattr(cloud_run, "connect", lambda db: Conn(real(db), kill_at))
        try:
            w.detect_cloud()
            break
        except Killed:
            pass
        finally:
            monkeypatch.setattr(cloud_run, "connect", real)
        # the first session's finding and its replacement never both stand, nor neither
        standing = w.rows(
            "SELECT attribution_reason FROM findings WHERE detector_id='CLD-004' "
            "AND session_instance LIKE '%H1%' AND retracted_at IS NULL"
        )
        assert len(standing) == 1
        seen.add(standing[0][0])
        kill_at += 1
    assert (
        old and seen == {"unmapped_at_expiry", "session_name_mismatch"} and kill_at > 20
    )
    assert everything_stored(w) == want


# -- rules -------------------------------------------------------------------------------------


def policy(statement):
    import json

    return {"policyDocument": json.dumps({"Statement": statement}), "roleName": "r"}


ALLOW_ALL = {"Effect": "Allow", "Action": "*", "Resource": "*"}
SERVICE = {"type": "AWSService", "invokedBy": "cloudformation.amazonaws.com"}
LINKED = (
    f"arn:aws:iam::{ACCOUNT}:role/aws-service-role/x.amazonaws.com/AWSServiceRoleForX"
)
AWS_POLICY = "arn:aws:iam::aws:policy/"
RULES = [
    # event name, its arguments, is the role bound, rules expected
    ("CreateAccessKey", {}, True, {"CLD-002": "high"}),
    ("CreateAccessKey", {}, False, {}),
    ("CreateAccessKey", {"identity": SERVICE}, False, {"CLD-002": "medium"}),
    ("CreateAccessKey", {"role": LINKED}, False, {"CLD-002": "medium"}),
    ("ListRoles", {}, True, {}),
    ("CreateAccessKey", {"source": "lookalike.amazonaws.com"}, True, {}),
    ("AttachUserPolicy", {"params": {"policyArn": f"{AWS_POLICY}IAMFullAccess"}}, False, {"CLD-003": "high"}),
    ("AttachUserPolicy", {"params": {"policyArn": f"{AWS_POLICY}ReadOnlyAccess"}}, False, {}),
    ("AttachUserPolicy", {"params": {"policyArn": f"arn:aws:iam::{ACCOUNT}:policy/AdministratorAccess"}}, False, {}),
    ("DetachUserPolicy", {"params": {"policyArn": f"{AWS_POLICY}AdministratorAccess"}}, False, {}),
    ("PutRolePolicy", {"params": policy([ALLOW_ALL])}, False, {"CLD-003": "high"}),
    ("PutRolePolicy", {"params": policy(ALLOW_ALL)}, False, {"CLD-003": "high"}),
    ("CreatePolicyVersion", {"params": policy([{**ALLOW_ALL, "Action": ["s3:Get*", "iam:*"]}])}, False, {"CLD-003": "high"}),
    ("PutRolePolicy", {"params": policy([{**ALLOW_ALL, "Effect": "Deny"}])}, False, {}),
    ("PutRolePolicy", {"params": policy([{**ALLOW_ALL, "Action": "s3:*"}])}, False, {}),
    ("PutRolePolicy", {"params": policy([{**ALLOW_ALL, "Resource": "arn:aws:s3:::b"}])}, False, {}),
    ("PutRolePolicy", {"params": {"policyDocument": "not json"}}, False, {}),
    ("PutRolePolicy", {"params": {"policyDocument": '["x"]'}}, False, {}),
]  # fmt: skip


@pytest.mark.parametrize("name,kwargs,bound,expected", RULES)
def test_iam_rules(name, kwargs, bound, expected):
    raw = cloudtrail(name, **{"source": "iam.amazonaws.com", **kwargs})
    event = cloud_record(raw, "cloudtrail_cwl", {})
    assert {h.detector_id: h.severity for h in evaluate(event, bound, 25)} == expected
    refused = cloud_record({**raw, "errorCode": "AccessDenied"}, "cloudtrail_cwl", {})
    assert evaluate(refused, bound, 25) == []


def test_iam_write_in_an_agents_session_counts_on_any_role(world):
    w = world()
    w.ingest(iam_write(role=OTHER_ROLE))
    w.detect_cloud()
    assert w.rows("SELECT COUNT(*) FROM findings") == [(0,)]  # whose session is unknown
    claim(w)
    w.detect_cloud()
    assert w.cloud_finding()[2:] == (AGENT_ENTITY, "boundary_violation")
    assert w.cld004() == ["role_not_bound"]


def test_resource_count_rule():
    event = cloud_record(cloudtrail(), "cloudtrail_cwl", {})
    for count, rules in ((25, []), (26, ["CLD-001"])):
        event["metadata"]["resource_count"] = count
        assert [h.detector_id for h in evaluate(event, False, 25)] == rules


# -- bindings ----------------------------------------------------------------------------------

VERSIONS = """
schema_version: 2
agent_id: a
owner: o
versions:
  - version: 1
    effective_from: "2026-01-01T00:00:00Z"
    approved_tools: {{s: [t]}}
    approval: {{by: x, at: "2026-01-01T00:00:00Z"}}
    {extra}
    cloud_principals:
      - {{role_arn: "{role}", exclusive: true, role_use: initial{window}}}
  - version: 2
    effective_from: "2026-06-01T00:00:00Z"
    approved_tools: {{s: [t]}}
"""


def bindings(tmp_path, extra="", window="", text=None, name="a"):
    folder = tmp_path / "bp"
    folder.mkdir(exist_ok=True)
    text = text or VERSIONS.format(role=ROLE, extra=extra, window=window)
    (folder / f"{name}.yaml").write_text(text, encoding="utf-8")
    return Bindings(load_blueprints(folder))


@pytest.mark.parametrize(
    "extra,window,first,last",
    [
        ("", "", 1, 5),  # superseded in June
        ('delegation_expires: "2026-03-01T00:00:00Z"', "", 1, 2),
        ('revoked_at: "2026-03-01T00:00:00Z"', "", 1, 2),
        (
            "",
            ', valid_from: "2026-02-01T00:00:00Z", valid_until: "2026-04-01T00:00:00Z"',
            2,
            3,
        ),
        (
            "",
            ', valid_from: "2025-01-01T00:00:00Z", valid_until: "2027-01-01T00:00:00Z"',
            1,
            5,
        ),
        (
            'revoked_at: "2026-03-01T00:00:00Z"',
            ', valid_until: "2027-01-01T00:00:00Z"',
            1,
            2,
        ),
    ],
)
def test_binding_holds_only_while_its_version_does(
    tmp_path, extra, window, first, last
):
    found = bindings(tmp_path, extra, window)
    months = [
        m
        for m in range(1, 13)
        if found.at(ROLE, datetime(2026, m, 15, tzinfo=timezone.utc))
    ]
    assert months == list(range(first, last + 1))
    assert found.at(OTHER_ROLE, datetime(2026, 2, 1, tzinfo=timezone.utc)) == []


@pytest.mark.parametrize(
    "old,new,message",
    [
        ("schema_version: 2", "schema_version: 1", "schema_version 2"),
        ("schema_version: 2", "schema_version: 3", "must be 1 or 2"),
        ("exclusive: true, ", "", "exclusive"),
        ("exclusive: true", 'exclusive: "yes"', "exclusive"),
        (", role_use: initial", "", "role_use"),
        ("role_use: initial", "role_use: both", "role_use"),
        (ROLE, "support-agent", "full IAM role ARN"),
        ("role_use: initial", "role_use: initial, until: x", "unknown"),
        ('approval: {by: x, at: "2026-01-01T00:00:00Z"}', "", "approval"),
    ],
)
def test_bad_bindings_are_refused(tmp_path, old, new, message):
    text = VERSIONS.format(role=ROLE, extra="", window="")
    assert old in text
    with pytest.raises(ValueError, match=message):
        bindings(tmp_path, text=text.replace(old, new))


def test_exclusive_role_of_two_agents_is_refused_unless_the_times_differ(tmp_path):
    bindings(tmp_path)
    second = VERSIONS.format(role=ROLE, extra="", window="").replace(
        "agent_id: a", "agent_id: b"
    )
    with pytest.raises(ValueError, match="bound to both a and b"):
        bindings(tmp_path, text=second, name="b")
    later = second.replace("2026-06-01", "2026-12-01").replace(
        "2026-01-01", "2026-06-01"
    )
    found = bindings(tmp_path, text=later, name="b")
    assert [
        b.agent_id for b in found.at(ROLE, datetime(2026, 7, 1, tzinfo=timezone.utc))
    ] == ["b"]


def test_bound_agent_without_an_active_key_is_named(tmp_path):
    found, now = bindings(tmp_path), datetime(2026, 2, 1, tzinfo=timezone.utc)
    assert found.without_key({}, now) == ["a"]
    assert found.without_key({"k": LogKey("k", "a", "retired")}, now) == ["a"]
    assert found.without_key({"k": LogKey("k", "a", "active")}, now) == []
    later = datetime(2026, 7, 1, tzinfo=timezone.utc)  # no longer bound
    assert found.without_key({}, later) == []


@pytest.mark.parametrize(
    "status,expected",
    [
        (None, ["missing_source_identity"]),  # its sessions could never be proven
        ("retired", ["missing_source_identity", "unmapped_at_expiry"]),
    ],
)
def test_agent_without_a_key_does_not_stop_the_others(
    world, monkeypatch, capsys, status, expected
):
    w = world()
    (w.blueprints / "b.yaml").write_text(
        BLUEPRINT.replace(ROLE, OTHER_ROLE).replace(AGENT, "agent-b"), encoding="utf-8"
    )
    keys = {"agent-key": LogKey("agent-key", AGENT, "active")}
    if status:
        keys["b"] = LogKey("b", "agent-b", status)
    monkeypatch.setattr(cloud_run, "load_log_keys", lambda: keys)
    w.session_start("H1")
    w.detect_agents()
    w.ingest(
        iam_write(),
        cloudtrail(role=OTHER_ROLE, h=None, n=2),
        cloudtrail(role=OTHER_ROLE, h="H9", n=3),
    )
    assert w.detect_cloud()["agents_without_key"] == ["agent-b"]
    expire(w)
    assert w.cloud_finding()[2:] == (AGENT_ENTITY, "resolved")
    assert sorted(w.cld004()) == expected
    found = load_blueprints(w.blueprints)
    monkeypatch.setattr(cloud_run, "load_blueprints", lambda d: found)
    assert cloud_run.main(["--db", str(w.db)]) == 1
    assert "agent-b" in capsys.readouterr().out


def test_command_reports_a_bad_blueprint(world, monkeypatch, capsys):
    w = world()
    assert cloud_run.main(["--db", str(w.db)]) == 0
    monkeypatch.setattr(
        cloud_run, "load_blueprints", lambda d: (_ for _ in ()).throw(ValueError("x"))
    )
    assert cloud_run.main(["--db", str(w.db)]) == 1
    assert "failed: x" in capsys.readouterr().out
    with closing(connect(w.db)) as conn:
        assert conn.execute("SELECT COUNT(*) FROM findings").fetchone() == (0,)


# -- keeping and showing -----------------------------------------------------------------------


def test_retention_keeps_what_an_active_incident_uses(world, tmp_path, monkeypatch):
    from detection.incidents import set_status
    from scripts import prune

    w = world()
    set_owner("correlation", w.db)
    w.session_start("H1")
    w.ingest(iam_write())
    w.everything()
    url = str(w.db).startswith("postgres")
    monkeypatch.setenv(
        "AI_TELEMETRY_DB_URL" if url else "AI_TELEMETRY_DB_PATH", str(w.db)
    )
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(w.agent_log))
    monkeypatch.setenv("TIP_CLOUD_EVIDENCE", str(w.cloud_log))
    monkeypatch.setattr(prune, "ROOT", tmp_path)
    monkeypatch.setattr(prune, "history_days", lambda: -20000)  # everything is old
    kept = "findings cloud_sessions cloud_verified_events agent_sessions incidents incident_findings"
    sizes = {t: w.rows(f"SELECT COUNT(*) FROM {t}") for t in kept.split()}
    assert all(rows == [(1,)] for rows in sizes.values())
    assert prune.main() == 0
    assert {t: w.rows(f"SELECT COUNT(*) FROM {t}") for t in sizes} == sizes
    assert len(list(w.cloud_log.rglob("*.jsonl"))) == 1

    set_status(w.cloud_finding()[0], "resolved", "ana", "fixed", w.db)
    for _ in range(2):  # sessions go once nothing refers to them
        assert prune.main() == 0
    for table in (
        *sizes,
        "finding_history",
        "incident_history",
        "incident_links",
        "correlation_runs",
    ):
        assert w.rows(f"SELECT COUNT(*) FROM {table}") == [(0,)], table
    assert list(w.cloud_log.rglob("*.jsonl")) == []


def test_retention_keeps_evidence_past_the_stored_ids(world, monkeypatch):
    """A finding stores its first event IDs only; the files of its other events count too."""
    from scripts import prune

    monkeypatch.setattr(cloud_run, "MAX_EVIDENCE", 1)
    monkeypatch.setattr(prune, "MAX_EVIDENCE", 1)
    w = world()
    set_owner("correlation", w.db)
    w.session_start("H1")
    files = {}
    for n, kwargs in {
        "first": {"role": OTHER_ROLE},
        "later": {"role": OTHER_ROLE, "t": 90},
        "other session": {"h": None, "role": f"{OTHER_ROLE}-x"},
    }.items():
        w.ingest(cloudtrail(n=len(files) + 1, **kwargs))
        (file,) = set(w.cloud_log.rglob("*.jsonl")) - set(files.values())
        files[n] = file.with_name(f"2020-01-0{len(files) + 1}.jsonl")
        rename_log(w, file, files[n])
    w.everything()
    assert w.cld004() == ["role_not_bound"]
    with closing(connect(w.db)) as conn:
        prune.prune_agent_logs(w.cloud_log, "2021-01-01", conn, cloud=True)
        prune.prune_agent_logs(w.cloud_log, "2021-01-01", conn, cloud=True)
    assert [n for n, f in files.items() if f.exists()] == ["first", "later"]
    assert w.rows("SELECT COUNT(*) FROM cloud_verified_events") == [(2,)]


def rename_log(w, old, new):
    """As if the file had been written on another day."""
    keys = [log_file_key(w.cloud_log, f) for f in (new, old)]
    for suffix in (".jsonl", ".chain"):
        old.with_suffix(suffix).rename(new.with_suffix(suffix))
    w.execute("UPDATE cloud_verified_events SET log_file=? WHERE log_file=?", keys)
    w.execute("UPDATE agent_log_checkpoints SET file_path=? WHERE file_path=?", keys)


def test_dashboard_shows_an_incident_about_a_role(tmp_path, monkeypatch):
    from pathlib import Path

    from streamlit.testing.v1 import AppTest

    from correlation.owner import set_owner
    from detection.incidents import incident_detail

    w = World(tmp_path, "cloud_detection.run")
    set_owner("correlation", w.db)
    w.agent_attack(None)
    w.ingest(iam_write())  # nobody has claimed its session yet
    w.everything()
    (event,) = incident_detail(w.cloud_finding()[0], w.db)["findings"][0][
        "cloud_events"
    ]
    assert event["call"] == "iam.amazonaws.com CreateAccessKey"
    assert "ASIA" not in str(incident_detail(w.cloud_finding()[0], w.db))
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(w.agent_log))
    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(w.db))
    page = (
        Path(__file__).resolve().parents[2]
        / "dashboard"
        / "pages"
        / "6_Agent_Activity.py"
    )
    app = AppTest.from_file(str(page), default_timeout=20)
    app.session_state["role"] = "admin"
    app.session_state["username"] = "local-admin"
    app.run()
    day = T0.date()
    app.date_input[0].set_value((day, day)).run()
    (agents,) = [s for s in app.selectbox if s.label == "Agent or AWS principal"]
    assert ROLE_ENTITY in agents.options
    agents.set_value(ROLE_ENTITY).run()
    assert not app.exception
    assert any("Attribution: pending" in c.value for c in app.caption)
