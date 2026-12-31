"""Find out what CloudTrail really records about an agent's AWS session.

    python scripts/aws_spike.py plan                       # what it would create; no AWS calls
    python scripts/aws_spike.py setup    --account ID      # create the resources
    python scripts/aws_spike.py exercise --account ID      # allowed and denied AssumeRole cases
    python scripts/aws_spike.py console-url --account ID   # one-time link to a console session
    python scripts/aws_spike.py tick     --account ID --hours 50   # one sample per class per interval
    python scripts/aws_spike.py collect                    # redacted fixtures and docs/aws-test-results.md
    python scripts/aws_spike.py delays [--log-group NAME]  # delivery delay per event class
    python scripts/aws_spike.py teardown --account ID      # delete everything setup created

Commands that change AWS need the account ID, checked against the credentials in use, so they can't
run in the wrong account. Everything created is named tip-g0* and listed in data/g0/state.json.
See docs/aws-deployer-guide.md for the runbook.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
import time
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
STATE = ROOT / "data" / "g0" / "state.json"
FIXTURES = ROOT / "tests" / "fixtures" / "cloudtrail"
RESULTS = ROOT / "docs" / "aws-test-results.md"
REGION = "us-east-1"
PATH = "/tip-g0/"
LOG_GROUP = "/tip-g0/cloudtrail"
TRAIL = "tip-g0"
DELIVERY_ROLE = "tip-g0-delivery"
AGENT_ROLES = ("tip-g0-initial", "tip-g0-chained", "tip-g0-chained-no-set")

PLAN = f"""Region {REGION}. Creates:
  S3 bucket       tip-g0-<random>          trail delivery, plus one small test object; private
  Log group       {LOG_GROUP}       14-day retention
  Trail           {TRAIL}                   management events, and data events for the test object only
  IAM roles       {PATH}{DELIVERY_ROLE}       lets CloudTrail write to that log group
                  {PATH}{AGENT_ROLES[0]}        assumable only by the current user, with a SourceIdentity
                  {PATH}{AGENT_ROLES[1]}        assumable only from the initial role
                  {PATH}{AGENT_ROLES[2]} the same, without sts:SetSourceIdentity
The agent roles can list bucket names and read and write the test object, nothing else.
Cost: cents. A second trail's management events are $2 per 100,000, log ingestion $0.50 per GB."""


def _client(name, credentials=None):
    import boto3

    keys = {}
    if credentials:
        keys = {
            "aws_access_key_id": credentials["AccessKeyId"],
            "aws_secret_access_key": credentials["SecretAccessKey"],
            "aws_session_token": credentials["SessionToken"],
        }
    return boto3.client(name, region_name=REGION, **keys)


def _state() -> dict:
    return json.loads(STATE.read_text(encoding="utf-8")) if STATE.exists() else {}


def _save(state: dict) -> None:
    STATE.parent.mkdir(parents=True, exist_ok=True)
    STATE.write_text(json.dumps(state, indent=2), encoding="utf-8")


def _confirm(account: str) -> str:
    """The caller's ARN, or an exit if the credentials belong to another account."""
    caller = _client("sts").get_caller_identity()
    if caller["Account"] != account:
        sys.exit(f"[AWS] these credentials are not for account {account}; nothing done")
    return caller["Arn"]


def _retry(action, seconds=90):
    """New IAM roles take a while to be usable everywhere."""
    from botocore.exceptions import ClientError

    end = time.monotonic() + seconds
    while True:
        try:
            return action()
        except ClientError:
            if time.monotonic() > end:
                raise
            time.sleep(5)


def _trust(principal: str, condition_key: str, actions: list[str]) -> str:
    return json.dumps(
        {
            "Version": "2012-10-17",
            "Statement": [
                {
                    "Effect": "Allow",
                    "Principal": {"AWS": principal},
                    "Action": actions,
                    "Condition": {"StringLike": {condition_key: "tip-g0-*"}},
                }
            ],
        }
    )


# -- commands that change AWS -------------------------------------------------------------


def setup(account: str) -> None:
    if _state():
        sys.exit("[AWS] already set up; run teardown first")
    user = _confirm(account)
    bucket = f"tip-g0-{uuid.uuid4().hex[:12]}"
    state = {"account": account, "user": user, "bucket": bucket, "calls": []}
    _save(state)  # before anything exists, so teardown always knows what to look for
    s3, iam, logs = _client("s3"), _client("iam"), _client("logs")
    trail_arn = f"arn:aws:cloudtrail:{REGION}:{account}:trail/{TRAIL}"

    s3.create_bucket(Bucket=bucket)
    s3.put_public_access_block(
        Bucket=bucket,
        PublicAccessBlockConfiguration={
            "BlockPublicAcls": True,
            "IgnorePublicAcls": True,
            "BlockPublicPolicy": True,
            "RestrictPublicBuckets": True,
        },
    )
    service = {"Service": "cloudtrail.amazonaws.com"}
    only_this_trail = {"StringEquals": {"aws:SourceArn": trail_arn}}
    s3.put_bucket_policy(
        Bucket=bucket,
        Policy=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": service,
                        "Action": "s3:GetBucketAcl",
                        "Resource": f"arn:aws:s3:::{bucket}",
                        "Condition": only_this_trail,
                    },
                    {
                        "Effect": "Allow",
                        "Principal": service,
                        "Action": "s3:PutObject",
                        "Resource": f"arn:aws:s3:::{bucket}/AWSLogs/{account}/*",
                        "Condition": only_this_trail,
                    },
                ],
            }
        ),
    )
    logs.create_log_group(logGroupName=LOG_GROUP)
    logs.put_retention_policy(logGroupName=LOG_GROUP, retentionInDays=14)
    group_arn = f"arn:aws:logs:{REGION}:{account}:log-group:{LOG_GROUP}:*"
    delivery = iam.create_role(
        Path=PATH,
        RoleName=DELIVERY_ROLE,
        AssumeRolePolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Principal": service,
                        "Action": "sts:AssumeRole",
                    }
                ],
            }
        ),
    )["Role"]["Arn"]
    iam.put_role_policy(
        RoleName=DELIVERY_ROLE,
        PolicyName="deliver",
        PolicyDocument=json.dumps(
            {
                "Version": "2012-10-17",
                "Statement": [
                    {
                        "Effect": "Allow",
                        "Action": ["logs:CreateLogStream", "logs:PutLogEvents"],
                        "Resource": group_arn,
                    }
                ],
            }
        ),
    )

    both = ["sts:AssumeRole", "sts:SetSourceIdentity"]
    initial = iam.create_role(
        Path=PATH,
        RoleName=AGENT_ROLES[0],
        AssumeRolePolicyDocument=_trust(user, "sts:SourceIdentity", both),
    )["Role"]["Arn"]
    chained = [
        _retry(
            lambda name=name, actions=actions: iam.create_role(
                Path=PATH,
                RoleName=name,
                AssumeRolePolicyDocument=_trust(initial, "aws:SourceIdentity", actions),
            )
        )["Role"]["Arn"]
        for name, actions in zip(AGENT_ROLES[1:], (both, both[:1]))
    ]
    state["roles"] = [initial, *chained]
    for name in AGENT_ROLES:
        iam.put_role_policy(
            RoleName=name,
            PolicyName="activity",
            PolicyDocument=json.dumps(
                {
                    "Version": "2012-10-17",
                    "Statement": [
                        {
                            "Effect": "Allow",
                            "Action": "s3:ListAllMyBuckets",
                            "Resource": "*",
                        },
                        {
                            "Effect": "Allow",
                            "Action": ["s3:GetObject", "s3:PutObject"],
                            "Resource": f"arn:aws:s3:::{bucket}/data/*",
                        },
                        {
                            "Effect": "Allow",
                            "Action": both,
                            "Resource": chained,
                        },
                    ],
                }
            ),
        )
    trail = _client("cloudtrail")
    _retry(
        lambda: trail.create_trail(
            Name=TRAIL,
            S3BucketName=bucket,
            IsMultiRegionTrail=False,
            IncludeGlobalServiceEvents=True,
            CloudWatchLogsLogGroupArn=group_arn,
            CloudWatchLogsRoleArn=delivery,
        )
    )
    trail.put_event_selectors(
        TrailName=TRAIL,
        AdvancedEventSelectors=[
            {
                "Name": "management",
                "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Management"]}
                ],
            },
            {
                "Name": "test object",
                "FieldSelectors": [
                    {"Field": "eventCategory", "Equals": ["Data"]},
                    {"Field": "resources.type", "Equals": ["AWS::S3::Object"]},
                    {
                        "Field": "resources.ARN",
                        "StartsWith": [f"arn:aws:s3:::{bucket}/data/"],
                    },
                ],
            },
        ],
    )
    trail.start_logging(Name=TRAIL)
    _save(state)
    # A new trail missed management events for its first one to two minutes.
    print(
        "[AWS] ready. Wait 5 minutes for the trail to start recording, then exercise."
    )


def _assume(role, name, identity=None, credentials=None):
    extra = {"SourceIdentity": identity} if identity else {}
    return _client("sts", credentials).assume_role(
        RoleArn=role, RoleSessionName=name, **extra
    )["Credentials"]


def _activity(credentials, bucket, *, encrypted=False) -> None:
    s3 = _client("s3", credentials)
    s3.list_buckets()  # management event
    # An encrypted write makes S3 call KMS for the session: activity through another service.
    extra = {"ServerSideEncryption": "aws:kms"} if encrypted else {}
    s3.put_object(Bucket=bucket, Key="data/probe", Body=b"tip-g0", **extra)


def exercise(account: str) -> None:
    from botocore.exceptions import ClientError

    user, state = _confirm(account), _state()
    if not state.get("roles"):
        sys.exit("[AWS] run setup first")
    initial, chained, chained_no_set = state["roles"]
    h = f"tip-g0-{uuid.uuid4()}"
    first = _retry(lambda: _assume(initial, h, h))
    # Until this works, a denial below could just mean the new role isn't visible yet.
    hop = _retry(lambda: _assume(chained, "renamed-by-caller", credentials=first))
    outcomes = []

    def case(name, expected, action):
        try:
            result, detail = "allowed", action()
        except ClientError as exc:
            code, detail = exc.response["Error"]["Code"], None
            # ValidationError is how STS refuses to change an identity that is already set.
            refusals = ("AccessDenied", "EntityAlreadyExists", "ValidationError")
            result = f"denied ({code})" if code in refusals else f"error: {code}"
        outcomes.append({"case": name, "expected": expected, "result": result, "h": h})
        print(f"[AWS] {name}: {result} (expected {expected})")
        return detail

    print(f"[AWS] session {h} as {user.split('/')[-1]}")
    case("initial: SourceIdentity set", "allowed", lambda: first)
    case("initial: no SourceIdentity", "denied", lambda: _assume(initial, h))
    case("initial: wrong SourceIdentity", "denied", lambda: _assume(initial, h, "x-1"))
    case("chained: new session name", "allowed", lambda: hop)
    case(
        "chained: SourceIdentity changed",
        "denied",
        lambda: _assume(chained, "hop", "tip-g0-other", first),
    )
    case(
        "chained: role without sts:SetSourceIdentity",
        "denied",
        lambda: _assume(chained_no_set, "hop", credentials=first),
    )
    same_name = case(
        "initial: same session name again (refresh)",
        "allowed",
        lambda: _assume(initial, h, h),
    )
    case(
        "second role with the same name under another path",
        "denied",
        lambda: _client("iam").create_role(
            Path="/tip-g0-other/",
            RoleName=AGENT_ROLES[0],
            AssumeRolePolicyDocument=_trust(
                user, "sts:SourceIdentity", ["sts:AssumeRole"]
            ),
        ),
    )
    _retry(lambda: _activity(first, state["bucket"], encrypted=True))
    _retry(lambda: _activity(hop, state["bucket"]))
    if same_name:
        _activity(same_name, state["bucket"])
    state["calls"] += outcomes
    _save(state)
    print("[AWS] done. Wait about 20 minutes, then run collect.")


def console_url(account: str) -> None:
    """A one-time link that opens the AWS console as the initial role."""
    from urllib.parse import urlencode
    from urllib.request import urlopen

    _confirm(account)
    h = f"tip-g0-{uuid.uuid4()}"
    c = _assume(_state()["roles"][0], h, h)
    session = json.dumps(
        {
            "sessionId": c["AccessKeyId"],
            "sessionKey": c["SecretAccessKey"],
            "sessionToken": c["SessionToken"],
        }
    )
    endpoint = "https://signin.aws.amazon.com/federation?"
    query = urlencode({"Action": "getSigninToken", "Session": session})
    with urlopen(endpoint + query, timeout=20) as reply:  # nosec B310 - fixed https address
        token = json.load(reply)["SigninToken"]
    login = {
        "Action": "login",
        "Issuer": "tip-g0",
        "Destination": "https://console.aws.amazon.com/s3/",
        "SigninToken": token,
    }
    print(endpoint + urlencode(login))


def tick(account: str, hours: float, minutes: float) -> None:
    """One management and one data event per interval, spread out so each is its own sample."""
    _confirm(account)
    state = _state()
    end = time.monotonic() + hours * 3600
    while True:
        h = f"tip-g0-{uuid.uuid4()}"
        try:
            _activity(_assume(state["roles"][0], h, h), state["bucket"])
        except Exception as exc:  # a dropped connection must not end a two-day run
            print(f"[AWS] sample skipped: {type(exc).__name__}")
        if time.monotonic() + minutes * 60 > end:
            return
        time.sleep(minutes * 60)


def teardown(account: str) -> None:
    """Delete only what setup named. Safe to repeat after a partial setup or teardown."""
    from botocore.exceptions import ClientError

    _confirm(account)
    state = _state()
    if state.get("account") != account:
        sys.exit("[AWS] no state for this account; nothing deleted")
    bucket, failed = state["bucket"], []

    def attempt(what, action):
        try:
            action()
        except ClientError as exc:
            code = exc.response["Error"]["Code"]
            if not re.search("NotFound|NoSuch|NotExist", code):
                failed.append(f"{what}: {code}")

    def empty_bucket():
        s3 = _client("s3")
        for page in s3.get_paginator("list_objects_v2").paginate(Bucket=bucket):
            keys = [{"Key": o["Key"]} for o in page.get("Contents", [])]
            if keys:
                s3.delete_objects(Bucket=bucket, Delete={"Objects": keys})
        s3.delete_bucket(Bucket=bucket)

    iam = _client("iam")
    attempt("trail", lambda: _client("cloudtrail").delete_trail(Name=TRAIL))
    for name in (*AGENT_ROLES, DELIVERY_ROLE):
        policy = "deliver" if name == DELIVERY_ROLE else "activity"
        attempt(
            f"policy of {name}",
            lambda: iam.delete_role_policy(RoleName=name, PolicyName=policy),
        )
        attempt(name, lambda: iam.delete_role(RoleName=name))
    attempt(
        "log group", lambda: _client("logs").delete_log_group(logGroupName=LOG_GROUP)
    )
    attempt("bucket", empty_bucket)
    if failed:
        sys.exit("[AWS] not deleted, run teardown again: " + "; ".join(failed))
    STATE.unlink()
    print("[AWS] everything setup created is gone")


# -- reading and redacting ----------------------------------------------------------------

_KEEP = {
    "": "eventVersion eventTime eventSource eventName awsRegion eventID eventType eventCategory "
    "recipientAccountId readOnly managementEvent errorCode sourceIPAddress sharedEventID "
    "sessionCredentialFromConsole "
    "userIdentity requestParameters responseElements",
    "userIdentity": "type principalId arn accountId accessKeyId userName invokedBy sessionContext",
    "sessionContext": "attributes sessionIssuer sourceIdentity",
    "attributes": "creationDate mfaAuthenticated",
    "sessionIssuer": "type principalId arn accountId userName",
    "requestParameters": "roleArn roleSessionName sourceIdentity durationSeconds bucketName key",
    "responseElements": "credentials assumedRoleUser sourceIdentity",
    "credentials": "accessKeyId expiration",
    "assumedRoleUser": "assumedRoleId arn",
}
_UNIQUE_ID = re.compile(r"\b(A[A-Z]{3})[A-Z0-9]{12,}\b")  # AKIA, ASIA, AROA, AIDA...


class Redactor:
    """Keeps an allow-list of fields and replaces every identifier with a stable stand-in, so two
    events that shared a key or principal still do."""

    def __init__(self, account: str, bucket: str = "", user: str = ""):
        self.plain = {account: "111122223333"}
        if bucket:
            self.plain[bucket] = "tip-g0-bucket"
        if user:
            self.plain[user] = "operator"
        self.ids: dict[str, str] = {}

    def text(self, value: str) -> str:
        for real, stand_in in self.plain.items():
            value = value.replace(real, stand_in)
        return _UNIQUE_ID.sub(
            lambda m: self.ids.setdefault(
                m[0], f"{m[1]}EXAMPLE{len(self.ids) + 1:09d}"
            ),
            value,
        )

    def event(self, record: dict, name: str = "") -> dict:
        allowed = _KEEP[name].split()
        out = {}
        for key in allowed:
            value = record.get(key)
            if value is None:
                continue
            if isinstance(value, dict):
                out[key] = self.event(value, key) if key in _KEEP else {}
            elif key == "sourceIPAddress" and not str(value).endswith(".amazonaws.com"):
                out[key] = value if value == "AWS Internal" else "192.0.2.1"
            else:
                out[key] = self.text(value) if isinstance(value, str) else value
        return out


def _log_events(log_group: str, start: datetime, pattern: str = ""):
    pages = _client("logs").get_paginator("filter_log_events")
    extra = {"filterPattern": pattern} if pattern else {}
    for page in pages.paginate(
        logGroupName=log_group, startTime=int(start.timestamp() * 1000), **extra
    ):
        for item in page["events"]:
            try:
                yield json.loads(item["message"]), item["ingestionTime"] / 1000
            except ValueError:
                continue


FIELDS = {
    "issuer ARN": lambda e: _dig(
        e, "userIdentity", "sessionContext", "sessionIssuer", "arn"
    ),
    "sourceIdentity": lambda e: _dig(
        e, "userIdentity", "sessionContext", "sourceIdentity"
    ),
    "session name": lambda e: (_dig(e, "userIdentity", "principalId") or "").partition(
        ":"
    )[2],
    "principalId": lambda e: _dig(e, "userIdentity", "principalId"),
    "accessKeyId": lambda e: _dig(e, "userIdentity", "accessKeyId"),
    "creationDate": lambda e: _dig(
        e, "userIdentity", "sessionContext", "attributes", "creationDate"
    ),
    "recipientAccountId": lambda e: e.get("recipientAccountId"),
    "eventID": lambda e: e.get("eventID"),
}


def _dig(value, *keys):
    for key in keys:
        value = value.get(key) if isinstance(value, dict) else None
    return value


def event_class(event: dict) -> str:
    if event.get("eventName") == "AssumeRole":
        return "AssumeRole"
    if event.get("eventType") == "AwsConsoleSignIn":
        return "console sign-in"
    if event.get("sessionCredentialFromConsole"):
        return "console session"
    if _dig(event, "userIdentity", "invokedBy"):
        return "through another service"
    return "data" if event.get("eventCategory") == "Data" else "management"


def field_table(events: list[dict]) -> str:
    """How many events of each class carry each field."""
    classes: dict[str, list[dict]] = {}
    for event in events:
        classes.setdefault(event_class(event), []).append(event)
    lines = [
        "| Event class | Events | " + " | ".join(FIELDS) + " |",
        "|---|---|" + "---|" * len(FIELDS),
    ]
    for name, members in sorted(classes.items()):
        counts = [str(sum(bool(get(e)) for e in members)) for get in FIELDS.values()]
        lines.append(f"| {name} | {len(members)} | " + " | ".join(counts) + " |")
    return "\n".join(lines)


def collect() -> None:
    state = _state()
    if not state:
        sys.exit("[AWS] run setup and exercise first")
    start = datetime.now(timezone.utc) - timedelta(days=13)
    ours = [
        e
        for e, _ in _log_events(LOG_GROUP, start)
        if "tip-g0-" in json.dumps(e.get("userIdentity", {}))
        or (e.get("eventName") == "AssumeRole" and "/tip-g0/" in json.dumps(e))
    ]
    user = state["user"].split("/")[-1]
    redactor = Redactor(state["account"], state["bucket"], user)
    captured: dict[str, list[dict]] = {}
    for event in ours:
        captured.setdefault(event_class(event), []).append(redactor.event(event))
    text = json.dumps(captured)
    leaked = [
        v for v in (state["account"], state["bucket"], *redactor.ids) if v in text
    ]
    if leaked:
        sys.exit("[AWS] redaction missed an identifier; nothing written")
    FIXTURES.mkdir(parents=True, exist_ok=True)
    for name, events in captured.items():
        file = FIXTURES / f"{name.lower().replace(' ', '-')}.json"
        # A handful per class is enough for a fixture; the table below counts all of them.
        file.write_text(json.dumps(events[:12], indent=2) + "\n", encoding="utf-8")
    cases = "\n".join(
        f"| {c['case']} | {c['expected']} | {c['result']} |" for c in state["calls"]
    )
    RESULTS.write_text(
        "# AWS test results\n\nWritten by `scripts/aws_spike.py collect` from real calls and captured "
        f"events.\n\n## Trust-policy cases\n\n| Case | Expected | Result |\n|---|---|---|\n{cases}\n\n"
        "## Fields present, by event class\n\nEach cell is how many of that class's events carry "
        f"the field.\n\n{field_table(ours)}\n",
        encoding="utf-8",
    )
    print(field_table(ours))
    print(f"[AWS] {len(ours)} events. Read {FIXTURES} yourself before committing it.")


# -- delivery delay -----------------------------------------------------------------------


def p99_upper_bound(samples: list[float]) -> float | None:
    """Upper 95% confidence bound of p99, from order statistics; None below 299 samples."""
    n, tail, at_or_below, term = len(samples), -1, 0.0, 0.99 ** len(samples)
    while tail < n and at_or_below + term <= 0.05:
        at_or_below += term
        tail += 1
        term *= (n - tail) / (tail + 1) * (0.01 / 0.99)
    return sorted(samples)[n - 1 - tail] if tail >= 0 else None


def delay_report(events) -> str:
    """``events``: (record, ingestion epoch seconds). Events of a class within one minute arrive
    together, so they count as one sample, the slowest of them."""
    bursts: dict[str, dict[int, float]] = {}
    totals: dict[str, int] = {}
    for event, ingested in events:
        happened = datetime.fromisoformat(
            event["eventTime"].replace("Z", "+00:00")
        ).timestamp()
        name = event_class(event)
        totals[name] = totals.get(name, 0) + 1
        burst = bursts.setdefault(name, {})
        minute = int(happened // 60)
        burst[minute] = max(burst.get(minute, 0.0), ingested - happened)
    lines = [
        "| Event class | Events | Samples | p50 | p95 | p99 | Allowance |",
        "|---|---|---|---|---|---|---|",
    ]
    for name, burst in sorted(bursts.items()):
        delays = sorted(burst.values())
        p50, p95, p99 = (
            f"{delays[min(len(delays) - 1, int(len(delays) * q))]:.0f} s"
            for q in (0.5, 0.95, 0.99)
        )
        bound = p99_upper_bound(delays)
        allowance = (
            f"{bound:.0f} s (upper 95% bound of p99)"
            if bound is not None and totals[name] >= 500
            else f"{delays[-1]:.0f} s (longest seen, provisional)"
        )
        if bound is None:
            p99 = "too few"
        lines.append(
            f"| {name} | {totals[name]} | {len(delays)} | {p50} | {p95} | {p99} | {allowance} |"
        )
    return "\n".join(lines)


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    sub = p.add_subparsers(dest="command", required=True)
    for name in ("plan", "collect"):
        sub.add_parser(name)
    for name in ("setup", "exercise", "console-url", "tick", "teardown"):
        s = sub.add_parser(name)
        s.add_argument("--account", required=True, help="12-digit AWS account ID")
        if name == "tick":
            s.add_argument("--hours", type=float, default=50)
            s.add_argument("--minutes", type=float, default=10)
    s = sub.add_parser("delays")
    s.add_argument("--log-group", default=LOG_GROUP)
    s.add_argument("--days", type=float, default=13)
    a = p.parse_args(argv)
    if a.command == "plan":
        print(PLAN)
    elif a.command == "collect":
        collect()
    elif a.command == "delays":
        start = datetime.now(timezone.utc) - timedelta(days=a.days)
        print(delay_report(_log_events(a.log_group, start)))
    elif a.command == "tick":
        tick(a.account, a.hours, a.minutes)
    else:
        {
            "setup": setup,
            "exercise": exercise,
            "console-url": console_url,
            "teardown": teardown,
        }[a.command](a.account)
    return 0


if __name__ == "__main__":
    sys.exit(main())
