"""G2: the cloud evidence log, its index, and how the pipeline fills it."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest

from ingestion import cloud_evidence, source_router
from ingestion import cloudwatch_connector as cwc
from ingestion.agent_events import LogIntegrityError
from ingestion.cloud_evidence import ORIGINAL_FIELDS, ingest, stored_events
from ingestion.cloudwatch_normalizer import normalize_cloudtrail_event
from ingestion.load_logs import events_to_frame
from processing.feature_engineering import engineer_features
from reporting.history_store import get_watermark
from tests.acceptance.world import cloudtrail

FIXTURES = Path(__file__).parent / "fixtures" / "cloudtrail"


@pytest.fixture
def env(tmp_path):
    class Env:
        db, log = str(tmp_path / "tip.db"), tmp_path / "cloud"

        def ingest(self, *pages, **kw):
            args = {"db": self.db, "log": self.log, "source_class": "cloudtrail_cwl"}
            return ingest(pages, **{**args, **kw})

        def files(self):
            return sorted(self.log.rglob("*.jsonl"))

        def lines(self):
            return [
                json.loads(x) for f in self.files() for x in f.read_bytes().splitlines()
            ]

        def sql(self, query):
            conn = sqlite3.connect(self.db)
            try:
                return conn.execute(query).fetchall()
            finally:
                conn.close()

        def indexed(self):
            return [e["event_id"][-1] for e in stored_events(self.db)]

    return Env()


def real_records():
    return [
        r
        for f in sorted(FIXTURES.glob("*.json"))
        for r in json.loads(f.read_text(encoding="utf-8"))
    ]


def test_real_batch_gives_the_same_features_from_the_evidence_log(env):
    records = real_records()
    env.ingest(records)
    before = [normalize_cloudtrail_event(r) for r in records]
    after = stored_events(env.db)  # one page to one file, so the order is the same
    assert len(after) == len(records)
    for old, new in zip(before, after):
        assert {k: old[k] for k in ORIGINAL_FIELDS} == {
            k: new[k] for k in ORIGINAL_FIELDS
        }
    frames = [engineer_features(events_to_frame(e)[0]) for e in (before, after)]
    assert len(frames[0]) == len(records)
    assert frames[0].equals(frames[1])


def test_captured_sessions_with_one_name_stay_apart(env):
    env.ingest(real_records())
    rows = env.sql(
        "SELECT DISTINCT session_instance FROM cloud_verified_events WHERE session_instance<>''"
    )
    starts = [r[0].split("|") for r in rows]
    names = [(principal, h) for principal, _, h in starts]
    assert len(names) - len(set(names)) == 1  # one session was a refresh of another
    # A call S3 made for a session has another key and still belongs to it.
    through = json.loads((FIXTURES / "through-another-service.json").read_text())[0]
    ((instance,),) = env.sql(
        "SELECT session_instance FROM cloud_verified_events "
        f"WHERE event_id='{through['eventID']}'"
    )
    assert (instance,) in rows
    assert (
        len(
            env.sql(
                f"SELECT 1 FROM cloud_verified_events WHERE session_instance='{instance}'"
            )
        )
        > 1
    )


@pytest.mark.parametrize("missing", ["principalId", "creationDate"])
def test_event_without_a_session_identifier_has_no_session(env, missing):
    record = cloudtrail()
    identity = record["userIdentity"]
    identity.pop(missing, None)
    identity["sessionContext"]["attributes"].pop(missing, None)
    env.ingest([record])
    assert env.sql("SELECT session_instance FROM cloud_verified_events") == [("",)]


@pytest.mark.parametrize(
    "identity, entity",
    [
        (
            {"type": "IAMUser", "arn": "arn:aws:iam::1:user/a/bob", "userName": "bob"},
            "aws-user:arn:aws:iam::1:user/a/bob",
        ),
        (
            {"type": "Root", "arn": "arn:aws-us-gov:iam::1:root", "accountId": "1"},
            "aws-root:aws-us-gov:1",
        ),
        (
            {"type": "AWSService", "invokedBy": "config.amazonaws.com"},
            "aws-service:config.amazonaws.com",
        ),
        ({"type": "AWSAccount", "accountId": "1"}, "aws-other:AWSAccount:1:-"),
        ({"type": "AssumedRole"}, "aws-other:AssumedRole:-:-"),
    ],
)
def test_principal_entity_ids(identity, entity):
    event = normalize_cloudtrail_event(cloudtrail(identity=identity))
    assert event["principal"]["entity_id"] == entity
    assert event["principal"]["session_instance"] == ""


def test_same_event_from_two_trails_is_one_line_and_two_accounts_are_two(env):
    other = {**cloudtrail(n=1), "recipientAccountId": "444455556666"}
    result = env.ingest([cloudtrail(n=1), cloudtrail(n=1)], [cloudtrail(n=1), other])
    assert (result["stored"], result["duplicates"]) == (2, 2)
    assert len(env.lines()) == 2


def test_records_without_cloudtrail_ids_are_counted_and_refused(env):
    anonymous = {k: v for k, v in cloudtrail().items() if k != "eventID"}
    unowned = {k: v for k, v in cloudtrail().items() if k != "recipientAccountId"}
    assert env.ingest([anonymous, unowned, {"junk": 1}])["rejected"] == 3
    assert env.files() == []


def test_killed_between_append_and_index_loses_and_repeats_nothing(env, monkeypatch):
    env.ingest([cloudtrail(n=1)])

    def killed(*a):
        raise KeyboardInterrupt

    with monkeypatch.context() as m:
        m.setattr(cloud_evidence, "_add_to_index", killed)
        with pytest.raises(KeyboardInterrupt):
            env.ingest([cloudtrail(n=2)])
    assert len(env.lines()) == 2 and env.indexed() == ["1"]
    result = env.ingest([cloudtrail(n=2), cloudtrail(n=3)])
    assert (result["stored"], result["duplicates"]) == (1, 1)
    assert env.indexed() == ["1", "2", "3"] and len(env.lines()) == 3


def test_killed_while_appending_loses_and_repeats_nothing(env):
    env.ingest([cloudtrail(n=1)])
    (file,) = env.files()
    with file.open("ab") as f:
        f.write(b'{"event_id": "half a li')
    env.ingest([cloudtrail(n=2)])
    assert env.indexed() == ["1", "2"] and len(env.lines()) == 2
    assert len(list(env.log.rglob("*.torn-*"))) == 1


def test_index_is_rebuilt_from_the_log(env):
    env.ingest([cloudtrail(n=1), cloudtrail(n=2)], [cloudtrail(n=3)])
    query = "SELECT event_id,session_instance,log_file,line_number,payload FROM cloud_verified_events ORDER BY event_id"
    before = env.sql(query)
    for file in Path(env.db).parent.glob("tip.db*"):
        file.unlink()
    env.ingest()
    assert env.sql(query) == before and len(before) == 3


def _old_day(env, day="2026-01-01"):
    """Move today's file, and what the index knows about it, to an earlier day."""
    (file,) = env.files()
    for suffix in (".jsonl", ".chain", ".lock"):
        file.with_suffix(suffix).rename(file.with_name(day + suffix))
    conn = sqlite3.connect(env.db)
    for table, column in (
        ("agent_log_checkpoints", "file_path"),
        ("cloud_verified_events", "log_file"),
    ):
        conn.execute(
            f"UPDATE {table} SET {column}=replace({column},?,?)", (file.stem, day)
        )
    conn.commit()
    conn.close()
    return file.with_name(f"{day}.jsonl")


@pytest.fixture
def alerts_on(monkeypatch):
    config = {
        "enabled": True,
        "min_severity": "high",
        "webhook_url": "https://hooks.example/x",
    }
    monkeypatch.setattr("reporting.alert_outbox._load_alert_config", lambda: config)


def _edit(file):
    file.write_bytes(file.read_bytes().replace(b"ListBuckets", b"ListBuckEts"))


def test_damaged_old_file_is_reported_and_new_events_are_still_stored(env, alerts_on):
    env.ingest([cloudtrail(n=1)])
    _edit(_old_day(env))
    for _ in range(2):
        (problem,) = env.ingest([cloudtrail(n=2)])["problems"]
        assert problem.startswith("cloud/2026-01-01.jsonl")
    assert env.indexed() == ["1", "2"]
    alerts = env.sql("SELECT run_id FROM alert_outbox")
    assert len(alerts) == 1 and alerts[0][0].startswith("INTEGRITY-")


def test_damaged_current_file_stops_storage(env, alerts_on):
    env.ingest([cloudtrail(n=1)])
    (file,) = env.files()
    _edit(file)
    with pytest.raises(LogIntegrityError, match="acknowledge"):
        env.ingest([cloudtrail(n=2)])
    assert env.indexed() == ["1"] and len(env.lines()) == 1
    assert env.sql("SELECT COUNT(*) FROM alert_outbox") == [(1,)]


def test_deleted_file_is_reported_until_acknowledged(env):
    from detection.run import main

    env.ingest([cloudtrail(n=1)])
    file = _old_day(env)
    file.unlink()
    (problem,) = env.ingest()["problems"]
    assert "missing" in problem
    args = ["--log", str(env.log), "--db", env.db, "--acknowledge-missing"]
    assert main([*args, "cloud/2026-01-01.jsonl", "disk failure"]) == 0
    assert env.ingest()["problems"] == []


def test_key_rotation_needs_no_new_day(env, monkeypatch):
    monkeypatch.setenv("TIP_CLOUD_LOG_KEY", "first")
    env.ingest([cloudtrail(n=1)])
    monkeypatch.setenv("TIP_CLOUD_LOG_KEY_ID", "cloud-b")
    monkeypatch.setenv("TIP_CLOUD_LOG_KEY", "second")
    monkeypatch.setenv("TIP_PREVIOUS_LOG_KEYS", '{"cloud": "first"}')
    assert env.ingest([cloudtrail(n=1), cloudtrail(n=2)])["problems"] == []
    assert sorted(env.indexed()) == ["1", "2"] and len(env.files()) == 2


def test_retention_removes_the_file_and_its_rows(env, monkeypatch):
    from reporting.db import connect
    from scripts.prune import prune_agent_logs

    env.ingest([cloudtrail(n=1)])
    old = _old_day(env)
    env.ingest([cloudtrail(n=2)])
    conn = connect(env.db)
    assert prune_agent_logs(env.log, "2026-06-01", conn, cloud=True) == 1
    conn.close()
    assert not old.exists() and env.indexed() == ["2"]
    assert env.ingest()["problems"] == []


# -- through the pipeline's fetch -----------------------------------------------------------


class _Logs:
    """CloudWatch with fixed pages; ``fail_at`` makes one page request fail."""

    def __init__(self, pages, fail_at=None):
        self.pages, self.fail_at, self.starts = pages, fail_at, []

    def client(self, _service):
        return self

    def filter_log_events(self, **kw):
        n = int(kw.get("nextToken", 0))
        if n == 0:
            self.starts.append(kw["startTime"])
        if n == self.fail_at:
            raise ConnectionError("the token expired")
        events = [
            {
                "message": json.dumps(r),
                "eventId": f"{n}-{i}",
                "logStreamName": "s",
                "timestamp": 1_796_000_000_000 + n,
                "ingestionTime": 1_796_000_300_000,
            }
            for i, r in enumerate(self.pages[n])
        ]
        more = {"nextToken": str(n + 1)} if n + 1 < len(self.pages) else {}
        return {"events": events, **more}


@pytest.fixture
def fetch(tmp_path, monkeypatch):
    monkeypatch.setattr(source_router, "is_cloudwatch_available", lambda *a: True)
    monkeypatch.setattr(cwc.time, "sleep", lambda s: None)

    def run(logs, max_events=100, **kw):
        monkeypatch.setattr(cwc, "_make_session", lambda region: logs)
        config = {**source_router._load_cw_config(), "max_events": max_events}
        monkeypatch.setattr(source_router, "_load_cw_config", lambda: config)
        return source_router.load_telemetry_auto(
            raw_path=str(tmp_path / "raw" / "cache.json"), **kw
        )

    return run


def test_events_are_stored_with_their_delivery_time_and_no_key_ids(fetch, tmp_path):
    delete_key = cloudtrail(
        "DeleteAccessKey",
        source="iam.amazonaws.com",
        params={"userName": "bob", "accessKeyId": "AKIAIOSFODNN7EXAMPLE"},
    )
    _, stats = fetch(_Logs([[delete_key, cloudtrail(n=2)]]))
    assert stats["cloud_evidence"]["stored"] == 2
    event = stored_events()[0]
    assert event["provenance"]["delivered_at"].startswith("2026-11-30")
    assert event["source_class"] == "cloudtrail_cwl"
    assert event["principal"]["access_key_digest"]
    assert {"type": "userName", "id": "bob"} in event["resources"]
    for file in tmp_path.rglob("*"):
        if file.is_file():
            data = file.read_bytes()
            assert b"AKIAIOSFODNN7EXAMPLE" not in data, file
            assert b"ASIAEXAMPLEH1" not in data, file


def test_interrupted_fetch_keeps_its_pages_and_resumes(fetch, tmp_path):
    pages = [[cloudtrail(n=1), cloudtrail(n=2)], [cloudtrail(n=3)]]
    _, stats = fetch(_Logs(pages, fail_at=1), dry_run=False)
    assert stats["cloudwatch_outcome"] == "failed"
    assert len(stored_events()) == 2
    assert get_watermark(cloud_evidence.WATERMARK) is None
    df, stats = fetch(_Logs(pages))
    assert (stats["cloud_evidence"]["stored"], len(df)) == (1, 3)
    assert get_watermark(cloud_evidence.WATERMARK)


def test_too_many_events_for_the_models_are_still_stored(fetch):
    with pytest.raises(cwc.EventLimitExceeded):
        fetch(_Logs([[cloudtrail(n=1), cloudtrail(n=2)]]), max_events=1)
    assert len(stored_events()) == 2
    assert get_watermark(cloud_evidence.WATERMARK) is None


class _TimedLogs(_Logs):
    """CloudWatch that honours the time window. ``ages``: minutes ago, oldest first."""

    def __init__(self, ages):
        now = datetime.now(timezone.utc)
        self.events = [
            (int((now - timedelta(minutes=age)).timestamp() * 1000), cloudtrail(n=n))
            for n, age in enumerate(ages, 1)
        ]

    def filter_log_events(self, **kw):
        return {
            "events": [
                {"message": json.dumps(r), "eventId": str(at), "timestamp": at}
                for at, r in self.events
                if kw["startTime"] <= at <= kw["endTime"]
            ]
        }


@pytest.mark.parametrize(
    "ages",
    [
        (100, 80, 60, 40, 20),
        (5, 4, 3, 2, 1),  # a burst inside the overlap, after a long silence
    ],
)
def test_backlog_over_the_limit_is_worked_off_run_by_run(fetch, ages):
    from reporting.history_store import processed_event_ids
    from scripts.run_pipeline import _commit_cloudwatch_checkpoint

    logs, sizes = _TimedLogs(ages), []
    while sum(sizes) < len(ages):
        df, stats = fetch(logs, max_events=2)
        _commit_cloudwatch_checkpoint(df, stats)
        sizes.append(len(df))
        assert 1 <= len(df) <= 2
    ids = [r["eventID"] for _, r in logs.events]
    assert processed_event_ids("cloudwatch", ids) == set(ids)
    assert len(stored_events()) == len(ids)


@pytest.mark.parametrize(
    "statement, expected",
    [
        ({"Action": "*", "Resource": "*"}, True),
        ({"NotAction": "s3:DeleteBucket", "Resource": "*"}, True),
        ({"Action": "iam:*", "NotResource": "arn:aws:s3:::x"}, True),
        ({"Action": "s3:GetObject", "NotResource": "arn:aws:s3:::x"}, False),
        ({"NotAction": "s3:*", "Resource": "arn:aws:s3:::x"}, False),
        ({"Effect": "Deny", "NotAction": "iam:*", "Resource": "*"}, False),
    ],
)
def test_everything_except_counts_as_admin(statement, expected):
    policy = json.dumps({"Statement": {"Effect": "Allow", **statement}})
    record = cloudtrail(
        "PutRolePolicy", source="iam.amazonaws.com", params={"policyDocument": policy}
    )
    assert cloud_evidence._grants_admin(record) is expected


def test_model_failure_repeats_the_batch_for_the_models_only(fetch):
    logs = _Logs([[cloudtrail(n=1), cloudtrail(n=2)]])
    first, _ = fetch(logs)
    # The run fails here, before its own checkpoint: the evidence mark has moved, theirs has not.
    again, stats = fetch(logs)
    assert list(first["event_id"]) == list(again["event_id"])
    assert stats["cloud_evidence"]["stored"] == 0 and len(stored_events()) == 2


def test_fetch_starts_from_the_older_mark(fetch, monkeypatch):
    from reporting.history_store import set_watermark

    logs = _Logs([[cloudtrail(n=1)]])
    set_watermark("cloudwatch", "2020-01-01T00:00:00Z")
    set_watermark(cloud_evidence.WATERMARK, "2020-06-01T00:00:00Z")
    fetch(logs)
    assert logs.starts == [1577836800000 - 600_000]


def test_first_run_after_an_upgrade_continues_from_the_models_mark(fetch):
    from reporting.history_store import set_watermark

    logs = _Logs([[cloudtrail(n=1)]])
    mark = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(minutes=5)
    set_watermark("cloudwatch", mark.isoformat())
    fetch(logs)
    assert logs.starts == [mark.timestamp() * 1000 - 600_000]


def test_dry_run_stores_nothing(fetch, tmp_path):
    fetch(_Logs([[cloudtrail(n=1)]]), dry_run=True)
    assert not (tmp_path / "cloud_evidence").exists()


def test_storage_failure_never_falls_back_to_other_data(fetch, monkeypatch, tmp_path):
    def full(*a, **k):
        raise OSError("disk full")

    monkeypatch.setattr(cloud_evidence, "ingest", full)
    with pytest.raises(ValueError, match="disk full"):
        fetch(_Logs([[cloudtrail(n=1)]]))
