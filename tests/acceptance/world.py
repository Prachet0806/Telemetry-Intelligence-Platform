"""One agent, one AWS role and one clock, for the end-to-end acceptance tests."""

import importlib
from contextlib import closing
from datetime import timedelta

from correlation.owner import set_owner
from detection.run import run_detection
from ingestion.agent_events import EventLog, make_event
from reporting.db import connect
from tests.test_detection import AGENT, T0, call

ACCOUNT = "111122223333"
ROLE = f"arn:aws:iam::{ACCOUNT}:role/agents/support-agent"
OTHER_ROLE = f"arn:aws:iam::{ACCOUNT}:role/agents/other"

BLUEPRINT = f"""
schema_version: 2
agent_id: {AGENT}
owner: support
versions:
  - version: 1
    effective_from: "2026-01-01T00:00:00Z"
    approved_tools: {{customer-db: [get_customer]}}
    approval: {{by: security, at: "2026-01-01T00:00:00Z"}}
    cloud_principals:
      - {{role_arn: "{ROLE}", exclusive: true, role_use: initial}}
"""


def cloudtrail(
    name="ListBuckets",
    *,
    h="H1",
    session_name=None,
    role=ROLE,
    t=60,
    n=1,
    source="s3.amazonaws.com",
    identity=None,
    params=None,
):
    """A CloudTrail record. ``h`` is the SourceIdentity; ``n`` makes the event and key unique."""
    context = {
        "sessionIssuer": {
            "type": "Role",
            "arn": role,
            "accountId": ACCOUNT,
            "userName": role.rsplit("/", 1)[1],
        },
        "attributes": {"creationDate": T0.isoformat(), "mfaAuthenticated": "false"},
    }
    if h:
        context["sourceIdentity"] = h
    return {
        "eventVersion": "1.10",
        "eventID": f"00000000-0000-4000-8000-{n:012d}",
        "eventTime": (T0 + timedelta(seconds=t)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "eventName": name,
        "eventSource": source,
        "awsRegion": "us-east-1",
        "recipientAccountId": ACCOUNT,
        "sourceIPAddress": "192.0.2.1",
        "requestParameters": params,
        "userIdentity": identity
        or {
            "type": "AssumedRole",
            "principalId": f"AROAEXAMPLE:{session_name or h or 'job'}",
            "accountId": ACCOUNT,
            "accessKeyId": f"ASIAEXAMPLE{h or 'NONE'}",
            "sessionContext": context,
        },
    }


def iam_write(**kwargs):
    """A high-severity cloud finding (CLD-002) when a bound role does it."""
    return cloudtrail(
        "CreateAccessKey",
        source="iam.amazonaws.com",
        params={"userName": "someone"},
        **kwargs,
    )


TOOLS_ONLY = f"""
schema_version: 1
agent_id: {AGENT}
owner: support
versions:
  - {{version: 1, effective_from: "2026-01-01T00:00:00Z", approved_tools: {{customer-db: [get_customer]}}}}
"""


class World:
    """``need`` names the module under test, kept as ``module``."""

    def __init__(self, tmp_path, need, blueprint=BLUEPRINT, db=None):
        self.module = importlib.import_module(need)
        self.root = tmp_path
        self.db = db or tmp_path / "tip.db"
        self.now = T0 + timedelta(hours=1)
        self.agent_log = (
            tmp_path / "agent"
        )  # signed with the agent's own key (conftest.py)
        self.cloud_log = tmp_path / "cloud"
        self.blueprints = tmp_path / "blueprints"
        self.blueprints.mkdir()
        (self.blueprints / "a.yaml").write_text(blueprint, encoding="utf-8")
        if (
            need == "correlation.run"
        ):  # these tests are about incidents, not the rehearsal
            set_owner("correlation", self.db)

    def session_start(self, h="H1", agent=AGENT, t=0):
        event = make_event(
            "agent.session.started",
            event_time=(T0 + timedelta(seconds=t)).isoformat(),
            agent_id=agent,
            server_id="customer-db",
            session_id="s",
            execution_id="s",
        )
        event["execution"]["host_session"] = h
        EventLog(self.agent_log).append(event)

    def agent_attack(self, h="H1", t=30):
        EventLog(self.agent_log).append(
            call("export_all_customers", ex=f"x{t}", t=t, host=h)
        )

    def detect_agents(self):
        summary = run_detection(self.agent_log, self.db, blueprint_dir=self.blueprints)
        self.execute(
            "UPDATE watermark SET last_event_time=? WHERE source='agent_index'",
            (self.now.isoformat(),),
        )
        return summary

    def ingest(self, *records, source_class="cloudtrail_cwl"):
        from ingestion.cloud_evidence import ingest

        result = ingest(
            [list(records)], db=self.db, log=self.cloud_log, source_class=source_class
        )
        self.execute(
            "UPDATE cloud_verified_events SET indexed_at=? WHERE analysed_at IS NULL",
            (self.now.isoformat(),),
        )
        return result

    def detect_cloud(self):
        from cloud_detection.run import run_cloud_detection

        return run_cloud_detection(self.db, blueprint_dir=self.blueprints, now=self.now)

    def correlate(self):
        from correlation.run import run_correlation

        return run_correlation(self.db)

    def everything(self):
        self.detect_agents()
        self.detect_cloud()
        self.correlate()

    def rows(self, sql, args=()):
        conn = connect(self.db)
        try:
            return conn.execute(sql, args).fetchall()
        finally:
            conn.close()

    def execute(self, sql, args=()):
        with closing(connect(self.db)) as conn, conn:
            conn.execute(sql, args)

    def cld004(self):
        """Reasons of the CLD-004 findings that still stand."""
        return [
            r[0]
            for r in self.rows(
                "SELECT attribution_reason FROM findings "
                "WHERE detector_id='CLD-004' AND retracted_at IS NULL"
            )
        ]

    def cloud_finding(self, detector="CLD-002"):
        """(incident_id, level, entity_id, attribution_state) of the only such finding."""
        (row,) = self.rows(
            "SELECT m.incident_id,m.level,f.entity_id,f.attribution_state FROM findings f "
            "LEFT JOIN incident_findings m ON m.finding_id=f.finding_id "
            "WHERE f.detector_id=? AND f.retracted_at IS NULL",
            (detector,),
        )
        return row

    def agent_incident(self):
        ((incident_id,),) = self.rows(
            "SELECT DISTINCT m.incident_id FROM incident_findings m "
            "JOIN findings f ON f.finding_id=m.finding_id WHERE f.detector_id='AGT-001'"
        )
        return incident_id

    def incident(self, incident_id):
        ((status, severity),) = self.rows(
            "SELECT status,severity FROM incidents WHERE incident_id=?", (incident_id,)
        )
        return status, severity

    def set_status(self, incident_id, status, reason=""):
        from detection.incidents import set_status

        set_status(incident_id, status, "analyst", reason, self.db)
