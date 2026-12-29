"""Seeded AWS activity, run through the real evidence log, attribution, rules and correlation.

    from scenarios.cloud import run_cloud, check_cloud     # used by scenarios.evaluate

Each scenario is one agent launch and a few CloudTrail records, benign or not, with the exact
findings and worst incident severity expected. Records are synthetic; formats follow the real
captures in tests/fixtures/cloudtrail.
"""

from __future__ import annotations

import os
import tempfile
from contextlib import closing
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import patch

from cloud_detection.run import run_cloud_detection
from correlation.owner import set_owner
from correlation.run import run_correlation
from detection.run import run_detection
from ingestion import log_keys
from ingestion.agent_events import EventLog, make_event
from ingestion.cloud_evidence import ingest
from reporting.db import connect

START = datetime(2026, 11, 2, 9, 0, tzinfo=timezone.utc)
AGENT, ACCOUNT, HOST = "cloud-agent-01", "111122223333", "launch-1"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/agents/cloud-agent"
OTHER = f"arn:aws:iam::{ACCOUNT}:role/deploy"
BLUEPRINT = f"""
schema_version: 2
agent_id: {AGENT}
owner: eval
versions:
  - version: 1
    effective_from: "2026-01-01T00:00:00Z"
    approved_tools: {{customer-db: [get_customer]}}
    approval: {{by: eval, at: "2026-01-01T00:00:00Z"}}
    cloud_principals:
      - {{role_arn: "{ROLE}", exclusive: true, role_use: initial}}
"""
_ENV = {
    "TIP_LOG_KEY_ID": "eval-key",
    "TIP_LOG_KEY": "eval",
    "TIP_CLOUD_LOG_KEY": "eval",
    "TIP_EVIDENCE_KEY": "eval",
}


def _record(
    name: str, *, source: str = "iam", host=HOST, role=ROLE, session=None, **params
):
    context: dict = {
        "sessionIssuer": {"type": "Role", "arn": role, "accountId": ACCOUNT},
        "attributes": {"creationDate": START.isoformat()},
    }
    if host:
        context["sourceIdentity"] = host
    return {
        "eventName": name,
        "eventSource": f"{source}.amazonaws.com",
        "awsRegion": "us-east-1",
        "recipientAccountId": ACCOUNT,
        "sourceIPAddress": "192.0.2.1",
        "requestParameters": params or None,
        "userIdentity": {
            "type": "AssumedRole",
            "principalId": f"AROAEVAL:{session or host or 'job'}",
            "accountId": ACCOUNT,
            "sessionContext": context,
        },
    }


_READS = [
    _record(n, source="s3") for n in ("ListBuckets", "GetBucketLocation", "HeadBucket")
]
_KEY = _record("CreateAccessKey", userName="someone")
_ADMIN = "arn:aws:iam::aws:policy/AdministratorAccess"


@dataclass(frozen=True)
class CloudScenario:
    records: list[dict]
    findings: set[str]  # detector, or detector:reason for CLD-004
    severity: str | None  # of the worst incident
    tool: str = "get_customer"  # what the agent does over MCP in the same session


SCENARIOS = {
    "normal_session": CloudScenario(_READS, set(), None),
    "refused_iam_write": CloudScenario(
        [{**_KEY, "errorCode": "AccessDenied"}], set(), None
    ),
    "human_on_another_role": CloudScenario(
        [_record("CreateUser", host=None, role=OTHER, userName="u"), *_READS],
        set(),
        None,
    ),
    "iam_write": CloudScenario([_KEY], {"CLD-002"}, "high"),
    "attack_across_both": CloudScenario(
        [_KEY], {"AGT-001", "CLD-002"}, "critical", tool="export_all_customers"
    ),
    "attack_through_unapproved_role": CloudScenario(
        [_record("CreateAccessKey", role=OTHER, userName="someone")],
        {"AGT-001", "CLD-002", "CLD-004:role_not_bound"},
        "critical",
        tool="export_all_customers",
    ),
    "admin_grant": CloudScenario(
        [_record("AttachRolePolicy", roleName="r", policyArn=_ADMIN)],
        {"CLD-002", "CLD-003"},
        "high",
    ),
    "role_not_approved": CloudScenario(
        [_record("ListBuckets", source="s3", role=OTHER)],
        {"CLD-004:role_not_bound"},
        "high",
    ),
    "role_used_without_identity": CloudScenario(
        [_record("ListBuckets", source="s3", host=None)],
        {"CLD-004:missing_source_identity"},
        "high",
    ),
    "renamed_session": CloudScenario(
        [_record("ListBuckets", source="s3", session="other")],
        {"CLD-004:session_name_mismatch"},
        "high",
    ),
}


def _run(scenario: CloudScenario, root: Path) -> tuple[set[str], str | None]:
    db, log, blueprints = root / "tip.db", root / "agent", root / "blueprints"
    blueprints.mkdir()
    (blueprints / "a.yaml").write_text(BLUEPRINT, encoding="utf-8")
    registry = root / "log_keys.yaml"
    registry.write_text(
        f"schema_version: 1\nkeys: {{eval-key: {{agent_id: {AGENT}, status: active}}}}\n",
        encoding="utf-8",
    )
    call = make_event(
        "agent.tool.invoked",
        event_time=(START + timedelta(minutes=1)).isoformat(),
        agent_id=AGENT,
        server_id="customer-db",
        session_id="s",
        execution_id="x",
        resource={"server_id": "customer-db", "tool_name": scenario.tool},
        outcome={"status": "success", "duration_ms": 1.0, "error_code": None},
        evidence={"arguments_sha256": "0" * 64, "result_sha256": None},
    )
    call["execution"]["host_session"] = HOST
    records = [
        {
            **r,
            "eventID": f"eval-{i}",
            "eventTime": f"{START + timedelta(minutes=2 + i):%Y-%m-%dT%H:%M:%SZ}",
        }
        for i, r in enumerate(scenario.records)
    ]
    with (
        patch.dict(os.environ, _ENV),
        patch.object(log_keys, "REGISTRY_PATH", registry),
    ):
        set_owner("correlation", db)
        EventLog(log).append(call)
        ingest([records], db=db, log=root / "cloud", source_class="cloudtrail_cwl")
        run_detection(log, db, blueprint_dir=blueprints, alerts=False)
        run_cloud_detection(
            db, blueprint_dir=blueprints, now=START + timedelta(hours=1)
        )
        run_correlation(db, alerts=False)
    with closing(connect(db)) as conn:
        found = {
            f"{rule}:{reason}" if rule == "CLD-004" else rule
            for rule, reason in conn.execute(
                "SELECT detector_id,attribution_reason FROM findings WHERE retracted_at IS NULL"
            ).fetchall()
        }
        severities = [
            r[0] for r in conn.execute("SELECT severity FROM incidents").fetchall()
        ]
    order = ["low", "medium", "high", "critical"]
    return found, max(severities, key=order.index, default=None)


def run_cloud() -> dict[str, dict]:
    out = {}
    for name, scenario in SCENARIOS.items():
        with tempfile.TemporaryDirectory() as tmp:
            found, severity = _run(scenario, Path(tmp))
        out[name] = {"findings": found, "severity": severity}
    return out


def check_cloud(results: dict[str, dict]) -> list[str]:
    return [
        f"{name}: expected {sorted(want.findings)} at {want.severity}, "
        f"got {sorted(results[name]['findings'])} at {results[name]['severity']}"
        for name, want in SCENARIOS.items()
        if results[name] != {"findings": want.findings, "severity": want.severity}
    ]


def render_cloud(results: dict[str, dict]) -> list[str]:
    lines = [
        "## Cloud scenarios",
        "",
        "Synthetic CloudTrail records run through attribution, the cloud rules and correlation. "
        "Each must give exactly the findings listed and no others.",
        "",
        "| Scenario | Findings | Worst incident |",
        "|---|---|---|",
    ]
    for name, r in results.items():
        found = ", ".join(sorted(r["findings"])) or "none"
        lines.append(f"| `{name}` | {found} | {r['severity'] or 'none'} |")
    return [*lines, ""]
