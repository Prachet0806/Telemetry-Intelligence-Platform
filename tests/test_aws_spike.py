"""The AWS capture kit, offline: nothing real survives redaction, and the statistics are right."""

import json

import pytest

from scripts import aws_spike
from tests.acceptance.world import cloudtrail

ACCOUNT, KEY, ROLE_ID = "987654321098", "ASIAQWERTYUIOPASDFGH", "AROAZXCVBNMASDFGHJKLQ"


def _real_event():
    event = cloudtrail(role=f"arn:aws:iam::{ACCOUNT}:role/tip-g0/tip-g0-initial")
    event["recipientAccountId"] = ACCOUNT
    event["sourceIPAddress"] = "203.0.113.77"
    event["userAgent"] = "secret-laptop"
    event["additionalEventData"] = {"note": "private"}
    event["userIdentity"].update(
        accountId=ACCOUNT,
        accessKeyId=KEY,
        principalId=f"{ROLE_ID}:tip-g0-1",
        arn=f"arn:aws:sts::{ACCOUNT}:assumed-role/tip-g0-initial/tip-g0-1",
    )
    event["requestParameters"] = {"bucketName": "tip-g0-abc", "Host": "private.example"}
    event["responseElements"] = {
        "credentials": {"accessKeyId": KEY, "sessionToken": "TOKEN", "expiration": "x"}
    }
    return event


def test_redaction_keeps_the_evidence_and_nothing_else():
    redactor = aws_spike.Redactor(ACCOUNT, "tip-g0-abc", "alice")
    out = redactor.event(_real_event())
    text = json.dumps(out)
    for secret in (
        ACCOUNT,
        KEY,
        ROLE_ID,
        "203.0.113.77",
        "secret-laptop",
        "private",
        "TOKEN",
        "tip-g0-abc",
    ):
        assert secret not in text
    identity = out["userIdentity"]
    assert identity["sessionContext"]["sourceIdentity"] == "H1"
    assert identity["principalId"].endswith(":tip-g0-1")
    assert identity["sessionContext"]["sessionIssuer"]["arn"].endswith(
        ":role/tip-g0/tip-g0-initial"
    )
    # the same key is recognisable as the same key, in another field and another event
    key = identity["accessKeyId"]
    assert key != KEY and out["responseElements"]["credentials"]["accessKeyId"] == key
    assert redactor.event(_real_event())["userIdentity"]["accessKeyId"] == key


def test_field_table_counts_missing_fields_per_class():
    console = cloudtrail(h=None)
    console["eventType"] = "AwsConsoleSignIn"
    table = aws_spike.field_table([cloudtrail(), cloudtrail(h=None), console])
    assert "| console sign-in | 1 | 1 | 0 |" in table
    assert "| management | 2 | 2 | 1 |" in table


def test_p99_bound_needs_299_samples_and_covers_p99():
    import random

    assert aws_spike.p99_upper_bound(list(range(298))) is None
    assert aws_spike.p99_upper_bound(list(range(299))) == 298  # the longest one
    rng = random.Random(1)
    covered = sum(
        aws_spike.p99_upper_bound([rng.random() for _ in range(1000)]) >= 0.99
        for _ in range(1000)
    )
    assert 940 <= covered <= 990  # at least 95%, and not simply the maximum every time


def test_a_burst_is_one_sample():
    events = [(cloudtrail(t=s), 0) for s in (0, 1, 2, 120)]
    happened = [
        aws_spike.datetime.fromisoformat(
            e["eventTime"].replace("Z", "+00:00")
        ).timestamp()
        for e, _ in events
    ]
    report = aws_spike.delay_report(
        [(e, at + 30) for (e, _), at in zip(events, happened)]
    )
    assert "| management | 4 | 2 | 30 s | 30 s | too few | 30 s (longest" in report


def test_commands_that_change_aws_refuse_the_wrong_account(monkeypatch, tmp_path):
    class Sts:
        def get_caller_identity(self):
            return {"Account": "1" * 12, "Arn": "arn:aws:iam::111111111111:user/x"}

    def client(name, credentials=None):
        assert name == "sts", f"{name} was used before the account check"
        return Sts()

    monkeypatch.setattr(aws_spike, "_client", client)
    monkeypatch.setattr(aws_spike, "STATE", tmp_path / "state.json")
    for command in ("setup", "exercise", "console-url", "tick", "teardown"):
        with pytest.raises(SystemExit, match="not for account"):
            aws_spike.main([command, "--account", "2" * 12])
    assert not (tmp_path / "state.json").exists()
    assert aws_spike.main(["plan"]) == 0


def test_captured_sessions_are_identified_without_the_access_key():
    """Contracts section 2 on real events: two same-named sessions stay apart, and a call S3 made for
    one of them stays with it."""
    events = [
        e
        for file in aws_spike.FIXTURES.glob("*.json")
        for e in json.loads(file.read_text(encoding="utf-8"))
        if e["userIdentity"]["type"] == "AssumedRole"
    ]
    sessions = {}
    for e in events:
        identity = e["userIdentity"]
        context = identity["sessionContext"]
        key = (
            identity["principalId"],
            context["attributes"]["creationDate"],
            context["sourceIdentity"],
        )
        sessions.setdefault(key, set()).add(identity["accessKeyId"])
    names = [(principal, h) for principal, _, h in sessions]
    assert len(names) - len(set(names)) == 1  # the refresh: same name, its own session
    (service_call,) = (e for e in events if "invokedBy" in e["userIdentity"])
    (keys,) = (
        k for k in sessions.values() if service_call["userIdentity"]["accessKeyId"] in k
    )
    assert len(keys) == 2  # keyed on the access key, this one session would be two
    assert (
        max(map(len, sessions.values())) == 5
    )  # and the console session would be five
