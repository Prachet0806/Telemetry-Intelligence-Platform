"""The required behaviours of the unified platform (docs/contracts.md), one test each.

Test numbers follow the acceptance list. 13 is already met: see
tests/test_mcp_proxy.py::test_host_session_must_be_a_valid_aws_session_name.
"""

import hashlib
import json
import threading

import pytest

from ingestion.cloudwatch_normalizer import normalize_cloudtrail_event
from tests.acceptance.world import (
    ACCOUNT,
    AGENT,
    OTHER_ROLE,
    ROLE,
    World,
    cloudtrail,
    iam_write,
)

AGENT_ENTITY = f"agent:{AGENT}"
ROLE_ENTITY = f"aws-role:{ROLE}"


def gate(name):
    """Expected to fail only because the gate's module is missing; any other failure is real."""
    return pytest.mark.xfail(strict=True, raises=ModuleNotFoundError, reason=name)


def test_the_acceptance_records_are_readable_today():
    """Keeps the shared builders honest while everything that uses them is expected to fail."""
    event = normalize_cloudtrail_event(iam_write())
    assert event["event_type"] == "iam_change" and event["action"] == "CreateAccessKey"
    issuer = iam_write()["userIdentity"]["sessionContext"]
    assert issuer["sourceIdentity"] == "H1" and issuer["sessionIssuer"]["arn"] == ROLE


# -- G2: durable cloud evidence -----------------------------------------------------------


@gate("G2")
def test_16_mock_and_local_events_never_enter_production_evidence(
    tmp_path, monkeypatch
):
    w = World(tmp_path, "ingestion.cloud_evidence")
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("TIP_LOG_KEY", "log-key-for-test")
    monkeypatch.setenv("TIP_EVIDENCE_KEY", "evidence-key-for-test")
    for source in ("mock", "fixture", "local", "csv_import", "s3_export"):
        with pytest.raises(ValueError):
            w.ingest(cloudtrail(), source_class=source)
    assert not list(w.cloud_log.rglob("*.jsonl"))


@gate("G2")
def test_17_replay_after_an_ml_failure_appends_nothing(tmp_path):
    w = World(tmp_path, "ingestion.cloud_evidence")
    records = [cloudtrail(n=1), cloudtrail(n=2)]
    w.ingest(*records)
    size = sum(f.stat().st_size for f in w.cloud_log.rglob("*.jsonl"))
    w.ingest(*records)  # the pipeline failed after this step and starts again
    assert sum(f.stat().st_size for f in w.cloud_log.rglob("*.jsonl")) == size


@gate("G2")
def test_18_interrupted_pagination_resumes_without_loss_or_duplicates(tmp_path):
    w = World(tmp_path, "ingestion.cloud_evidence")
    pages = [[cloudtrail(n=1), cloudtrail(n=2)], [cloudtrail(n=3)]]

    def cut_short():
        yield pages[0]
        raise ConnectionError("expired token")

    target = {"db": w.db, "log": w.cloud_log, "source_class": "cloudtrail_cwl"}
    with pytest.raises(ConnectionError):
        w.module.ingest(cut_short(), **target)
    w.module.ingest(pages, **target)
    ids = w.rows("SELECT event_id FROM cloud_verified_events ORDER BY event_id")
    assert [i[0][-1] for i in ids] == ["1", "2", "3"]
    lines = sum(len(f.read_bytes().splitlines()) for f in w.cloud_log.rglob("*.jsonl"))
    assert lines == 3


@gate("G2")
def test_21_original_field_hash_is_preserved(tmp_path):
    w = World(tmp_path, "ingestion.cloud_evidence")
    event = normalize_cloudtrail_event(iam_write())
    original = {k: event[k] for k in w.module.ORIGINAL_FIELDS}
    digest = hashlib.sha256(json.dumps([original], sort_keys=True).encode()).hexdigest()
    assert digest == GOLDEN_HASH


# The digest of iam_write() from the normalizer as it was at G1.
GOLDEN_HASH = "ce760c3b856773dbbfc52941a9894dcc6342bc9d97db4b3d055c2a9090fb3447"


def test_21_golden_hash_matches_the_normalizer_before_g2():
    """Today every field is an original field. G2 adds fields, and replaces this test with 21."""
    event = normalize_cloudtrail_event(iam_write())
    digest = hashlib.sha256(json.dumps([event], sort_keys=True).encode()).hexdigest()
    assert digest == GOLDEN_HASH


# -- G3: sessions -------------------------------------------------------------------------


@gate("G3")
def test_09_session_without_tool_calls_is_mapped(tmp_path):
    w = World(tmp_path, "detection.sessions")
    w.session_start("H1")
    w.detect_agents()
    assert w.rows("SELECT agent_id FROM agent_sessions WHERE host_session='H1'") == [
        (AGENT,)
    ]


# -- G4: attribution and cloud detection --------------------------------------------------


@gate("G4")
def test_04_changed_session_name_is_attributed_and_flagged(tmp_path):
    w = World(tmp_path, "cloud_detection.run")
    w.session_start("H1")
    w.detect_agents()
    w.ingest(iam_write(session_name="something-else"))
    w.detect_cloud()
    assert w.cloud_finding()[2] == AGENT_ENTITY
    assert w.cld004() == ["session_name_mismatch"]


@gate("G4")
def test_05_unbound_role_is_flagged_and_stays_attributed(tmp_path):
    w = World(tmp_path, "cloud_detection.run")
    w.session_start("H1")
    w.detect_agents()
    w.ingest(iam_write(role=OTHER_ROLE))
    w.detect_cloud()
    assert w.cld004() == ["role_not_bound"]
    assert w.rows(
        "SELECT entity_id,attribution_state FROM findings WHERE detector_id='CLD-004'"
    ) == [(AGENT_ENTITY, "boundary_violation")]


@gate("G4")
def test_06_exclusive_role_without_source_identity_is_flagged_at_once(tmp_path):
    w = World(tmp_path, "cloud_detection.run")
    w.ingest(iam_write(h=None))
    w.detect_cloud()
    assert w.cld004() == ["missing_source_identity"]
    assert w.cloud_finding()[2] == AGENT_ENTITY


@gate("G4")
def test_07_unmapped_source_identity_is_pending_first(tmp_path):
    w = World(tmp_path, "cloud_detection.run")
    w.ingest(iam_write())
    w.detect_cloud()
    assert w.cld004() == []
    assert w.cloud_finding()[2:] == (ROLE_ENTITY, "pending")


@gate("G4")
def test_08_pending_resolves_when_the_session_start_is_indexed(tmp_path):
    w = World(tmp_path, "cloud_detection.run")
    w.ingest(iam_write())
    w.detect_cloud()
    w.session_start("H1")
    w.detect_agents()
    w.detect_cloud()  # no new CloudTrail events
    assert w.cloud_finding()[2:] == (AGENT_ENTITY, "resolved") and w.cld004() == []


@gate("G4")
def test_14_attach_role_policy_by_an_aws_service(tmp_path):
    w = World(tmp_path, "cloud_detection.run")
    service = {"type": "AWSService", "invokedBy": "cloudformation.amazonaws.com"}
    w.ingest(
        cloudtrail(
            "AttachRolePolicy",
            source="iam.amazonaws.com",
            identity=service,
            params={
                "roleName": "r",
                "policyArn": f"arn:aws:iam::{ACCOUNT}:policy/read",
            },
        )
    )
    w.detect_cloud()
    assert w.rows(
        "SELECT severity,entity_id FROM findings WHERE detector_id='CLD-002'"
    ) == [("medium", "aws-service:cloudformation.amazonaws.com")]


# -- G5a: correlation ---------------------------------------------------------------------


@gate("G5a")
def test_01_same_session_joins_at_level_1(tmp_path):
    w = World(tmp_path, "correlation.run")
    w.session_start("H1")
    w.agent_attack("H1")
    w.ingest(iam_write())
    w.everything()
    assert w.cloud_finding() == (w.agent_incident(), 1, AGENT_ENTITY, "resolved")


@gate("G5a")
def test_02_cloud_finding_delivered_late_joins_its_session(tmp_path):
    w = World(tmp_path, "correlation.run")
    w.session_start("H1")
    w.agent_attack("H1")
    w.everything()
    before = w.agent_incident()
    w.ingest(iam_write(t=120))
    w.everything()
    assert w.cloud_finding()[:2] == (before, 1)


@gate("G5a")
def test_03_another_session_of_the_same_role_does_not_join(tmp_path):
    w = World(tmp_path, "correlation.run")
    w.session_start("H1")
    w.session_start("H2")
    w.agent_attack("H1")
    w.ingest(iam_write(h="H2"))
    w.everything()
    incident_id, _, entity, _ = w.cloud_finding()
    assert entity == AGENT_ENTITY and incident_id != w.agent_incident()


def _principal_incident_then_mapping(w):
    """A cloud finding on its own incident, whose session is then mapped to the agent."""
    w.agent_attack("H1")
    w.ingest(iam_write())
    w.everything()
    source = w.cloud_finding()[0]
    assert source != w.agent_incident()
    w.session_start("H1")
    return source


@gate("G5a")
def test_10_untriaged_incident_gives_up_its_finding_and_a_triaged_one_keeps_it(
    tmp_path,
):
    for triaged in (False, True):
        root = tmp_path / str(triaged)
        root.mkdir()
        w = World(root, "correlation.run")
        source = _principal_incident_then_mapping(w)
        if triaged:
            w.set_status(source, "investigating")
        w.everything()
        owner = w.cloud_finding()[0]
        links = w.rows("SELECT kind FROM incident_links")
        if triaged:
            assert owner == source and w.incident(source)[0] == "investigating"
            assert links == [("related_to",)]
        else:
            assert owner == w.agent_incident() and links == [("re_attributed_to",)]


@gate("G5a")
def test_11_emptied_incident_is_resolved_and_names_its_successor(tmp_path):
    w = World(tmp_path, "correlation.run")
    source = _principal_incident_then_mapping(w)
    w.everything()
    assert w.incident(source)[0] == "resolved"
    reasons = w.rows(
        "SELECT reason FROM incident_history WHERE incident_id=? AND new_status='resolved'",
        (source,),
    )
    assert reasons == [(f"re-attributed to {w.agent_incident()}",)]


@gate("G5a")
def test_12_concurrent_triage_is_never_overwritten(tmp_path):
    w = World(tmp_path, "correlation.run")
    source = _principal_incident_then_mapping(w)
    w.detect_agents()
    w.detect_cloud()
    barrier, refused = threading.Barrier(2), []

    def triage():
        barrier.wait()
        try:
            w.set_status(source, "investigating")
        except ValueError:
            refused.append(True)

    analyst = threading.Thread(target=triage)
    analyst.start()
    barrier.wait()
    w.correlate()
    analyst.join()
    owner, status = w.cloud_finding()[0], w.incident(source)[0]
    if refused:  # correlation won: the analyst was told, and nothing was half done
        assert (owner, status) == (w.agent_incident(), "resolved")
    else:  # the analyst won: their status and their finding are untouched
        assert (owner, status) == (source, "investigating")


@gate("G5a")
def test_15_false_positive_covers_the_finding_and_not_a_similar_one(tmp_path):
    w = World(tmp_path, "correlation.run")
    w.session_start("H1")
    w.ingest(iam_write(n=1))
    w.everything()
    first = w.cloud_finding()[0]
    w.set_status(first, "false_positive", "known change")
    w.everything()
    assert w.incident(first)[0] == "false_positive"
    w.ingest(iam_write(n=2, t=90))
    w.everything()
    assert w.incident(first)[0] == "false_positive"
    assert w.rows("SELECT COUNT(*) FROM incidents WHERE status='open'") == [(1,)]


@gate("G5a")
def test_20_severity_is_the_highest_finding_unless_the_escalation_applies(tmp_path):
    for session, expected in (("H1", "critical"), (None, "high")):
        root = tmp_path / str(session)
        root.mkdir()
        w = World(root, "correlation.run")
        w.session_start("H1")
        w.agent_attack("H1")
        w.ingest(iam_write(h=session))  # without a session the join is Level 2
        w.everything()
        assert w.incident(w.agent_incident())[1] == expected


# -- G5b: cutover -------------------------------------------------------------------------


@gate("G5b")
def test_19_first_correlation_after_cutover_queues_no_duplicate_alert(tmp_path):
    w = World(tmp_path, "correlation.owner")
    w.agent_attack("H1")
    w.detect_agents()
    before = w.rows("SELECT run_id FROM alert_outbox ORDER BY run_id")
    w.module.set_owner("correlation", db=w.db)
    w.everything()
    assert w.rows("SELECT run_id FROM alert_outbox ORDER BY run_id") == before
