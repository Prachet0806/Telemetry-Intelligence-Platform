"""G6: every API route with every scope, and one cross-domain incident on the dashboard."""

import sqlite3
import time
import types
from datetime import date
from pathlib import Path

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

import api.main as api
from tests.acceptance.world import AGENT, OTHER_ROLE, ROLE, World, cloudtrail, iam_write
from tests.test_detection import T0

ISSUER, AUDIENCE = "https://idp.example", "tip-api"
SCOPES = ("tip:read", "tip:export", "tip:triage")
KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
ENTITY = f"agent:{AGENT}"
ROUTES = {
    "GET /brief/latest": "tip:read",
    "GET /brief/{run_id}": "tip:read",
    "GET /runs": "tip:read",
    "GET /entities": "tip:read",
    "GET /incidents": "tip:read",
    "GET /incidents/{incident_id}": "tip:read",
    "GET /findings": "tip:read",
    "GET /findings/{finding_id}": "tip:read",
    "GET /findings/{finding_id}/evidence": "tip:read",
    "GET /export/csv": "tip:export",
    "GET /export/pdf": "tip:export",
    "GET /export/incidents/{incident_id}": "tip:export",
    "POST /incidents/{incident_id}/status": "tip:triage",
    "POST /incidents/{incident_id}/severity": "tip:triage",
}


def token(scope):
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "ana", "scope": scope}
    claims["exp"] = int(time.time()) + 300
    return jwt.encode(claims, KEY, algorithm="RS256")


@pytest.fixture
def client(monkeypatch):
    monkeypatch.setenv("OIDC_ISSUER", ISSUER)
    monkeypatch.setenv("OIDC_AUDIENCE", AUDIENCE)
    key = types.SimpleNamespace(key=KEY.public_key())
    idp = types.SimpleNamespace(get_signing_key_from_jwt=lambda _token: key)
    monkeypatch.setattr(api, "_jwks_client", lambda _issuer: idp)
    monkeypatch.setattr(api, "_latest_brief", lambda: {"Severity": "Low"})
    return TestClient(api.app)


def ask(client, path, scope="tip:read", body=None):
    headers = {"Authorization": f"Bearer {token(scope)}"} if scope else {}
    if body is None:
        return client.get(path, headers=headers)
    return client.post(path, headers=headers, json=body)


@pytest.fixture
def story(tmp_path, db, monkeypatch):
    """An agent's attack and what its session then did in AWS, joined in one incident."""
    w = World(tmp_path, "correlation.run", db=db)
    w.session_start("H1")
    w.agent_attack("H1")
    w.ingest(iam_write(n=1), cloudtrail(n=2, role=OTHER_ROLE))
    w.everything()
    postgres = db.startswith("postgres")
    monkeypatch.setenv(
        "AI_TELEMETRY_DB_URL" if postgres else "AI_TELEMETRY_DB_PATH", db
    )
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(w.agent_log))
    return w


# -- scopes -------------------------------------------------------------------------------------


def test_every_route_is_in_the_scope_table():
    paths = api.app.openapi()["paths"]
    served = {
        f"{verb.upper()} {path}" for path, verbs in paths.items() for verb in verbs
    }
    assert served - {"GET /health"} == ROUTES.keys()


@pytest.mark.parametrize("route", ROUTES)
def test_route_opens_only_with_its_own_scope(client, route):
    verb, path = route.split(" ")
    path = path.replace("{", "").replace("}", "")
    body = {"status": "resolved", "severity": "low", "reason": "r"}
    body = body if verb == "POST" else None
    assert ask(client, path, None, body).status_code == 401
    for scope in ("", "tip:other", *SCOPES):
        code = ask(client, path, scope or "none", body).status_code
        assert (code in (200, 404)) if scope == ROUTES[route] else code == 403, scope


def test_shared_key_reads_but_never_triages(client, story, monkeypatch):
    """The history has to say who did it, and a key that everyone shares can't."""
    monkeypatch.delenv("OIDC_ISSUER")
    monkeypatch.setenv("API_KEY", "shared")
    incident, headers = story.agent_incident(), {"Authorization": "Bearer shared"}
    path = f"/incidents/{incident}"
    assert client.get(path, headers=headers).status_code == 200
    change = {"status": "resolved", "reason": "r"}
    answer = client.post(f"{path}/status", headers=headers, json=change)
    assert answer.status_code == 403
    assert story.incident(incident) == ("open", "critical")


# -- what they answer ---------------------------------------------------------------------------


def test_incident_can_be_followed_to_its_evidence(client, story):
    (entity,) = ask(client, "/entities").json()
    assert entity["entity_id"] == ENTITY and entity["active_incidents"] == 1
    assert entity["worst_active_severity"] == "critical"
    (incident,) = ask(client, f"/incidents?entity={AGENT}&status=active").json()
    assert ask(client, "/incidents?status=resolved").json() == []
    assert ask(client, "/incidents?page=1&size=1").json() == []
    detail = ask(client, f"/incidents/{incident['incident_id']}").json()
    assert detail["severity"] == detail["computed_severity"] == "critical"
    findings = {f["rule_id"]: f for f in detail["findings"]}
    cloud = findings["CLD-002"]
    assert (cloud["level"], cloud["rationale"]) == (1, "same_session")
    assert cloud["matched_finding_id"] == findings["AGT-001"]["finding_id"]
    assert cloud["principal_entity_id"] == f"aws-role:{ROLE}"
    listed = ask(client, f"/findings?entity={ENTITY}").json()
    assert {f["finding_id"] for f in listed} == {
        f["finding_id"] for f in detail["findings"]
    }
    for rule, call in (("CLD-002", "CreateAccessKey"), ("AGT-001", "export_all_cust")):
        path = f"/findings/{findings[rule]['finding_id']}"
        assert ask(client, path).json()["incident_id"] == incident["incident_id"]
        evidence = ask(client, f"{path}/evidence")
        assert call in evidence.text
        assert evidence.json()["missing"] == 0 and evidence.json()["total"] >= 1
    path = f"/export/incidents/{incident['incident_id']}"
    export = ask(client, path, "tip:export")
    assert "CreateAccessKey" in export.text and "export_all_cust" in export.text
    assert "ASIA" not in export.text  # never an access key ID


def test_evidence_that_retention_removed_is_counted(client, story):
    ((finding,),) = story.rows(
        "SELECT finding_id FROM findings WHERE detector_id='CLD-002'"
    )
    story.execute("DELETE FROM cloud_verified_events")
    evidence = ask(client, f"/findings/{finding}/evidence").json()
    assert evidence == {"events": [], "missing": 1, "total": 1}


def test_triage_records_who_and_refuses_what_is_not_allowed(client, story):
    path = f"/incidents/{story.agent_incident()}"

    def post(what, **body):
        return ask(client, f"{path}/{what}", "tip:triage", body)

    lowered = post("severity", severity="low", reason="test account")
    assert (lowered.json()["severity"], lowered.json()["computed_severity"]) == (
        *("low", "critical"),
    )
    assert lowered.json()["confidence"] == "high"  # still that of the findings
    assert post("severity", severity="low", reason=" ").status_code == 409
    assert post("severity", severity="none", reason="r").status_code == 422
    assert post("status", status="resolved").status_code == 409  # needs a reason
    assert post("status", status="deleted", reason="r").status_code == 422
    closed = post("status", status="resolved", reason="planned").json()
    assert closed["status"] == "resolved"
    assert closed["history"][-1]["actor"] == "api:ana"
    assert closed["history"][-1]["reason"] == "planned"
    assert post("severity", severity="high", reason="r").status_code == 409


def test_unknown_ids_and_an_empty_database(client):
    for path in ("/entities", "/incidents", "/findings"):
        assert ask(client, path).json() == []
    for path in ("/incidents/x", "/findings/x", "/findings/x/evidence"):
        assert ask(client, path).status_code == 404
    assert ask(client, "/export/incidents/x", "tip:export").status_code == 404
    assert ask(client, "/incidents?size=501").status_code == 422


def test_locked_database_is_not_reported_as_no_incidents(client, monkeypatch):
    def locked(*_args):
        raise sqlite3.OperationalError("database is locked")

    broken = types.SimpleNamespace(execute=locked, close=lambda: None)
    monkeypatch.setattr("detection.incidents.connect_readonly", lambda _db: broken)
    for path in ("/incidents", "/incidents/x"):
        with pytest.raises(sqlite3.OperationalError, match="locked"):
            ask(client, path)


# -- dashboard ----------------------------------------------------------------------------------


def workspace(role):
    from streamlit.testing.v1 import AppTest

    page = Path(api.__file__).parents[1] / "dashboard/pages/6_Agent_Activity.py"
    app = AppTest.from_file(str(page), default_timeout=20)
    app.session_state["role"], app.session_state["username"] = role, "ana"
    app.run()
    app.date_input[0].set_value((T0.date(), T0.date())).run()
    assert not app.exception
    return app


def text(app):
    return "\n".join(e.value for e in [*app.markdown, *app.caption, *app.warning])


def test_dashboard_explains_a_joined_incident(story):
    shown = text(workspace("analyst"))
    assert f"about **{ENTITY}**" in shown and "from its findings: **critical**" in shown
    assert f"done as **aws-role:{ROLE}**" in shown
    assert (
        "Joined: level 1, same session as the agent's own activity, matched with AGT-001"
        in shown
    )
    assert "Attribution: resolved" in shown
    ((count,),) = story.rows("SELECT COUNT(*) FROM findings")
    metrics = {m.label: m.value for m in workspace("analyst").metric}
    assert count > 1 and metrics["Findings"] == str(count)  # AWS findings too


def test_dashboard_can_reopen_the_last_incident(story):
    incident = story.agent_incident()
    story.set_status(incident, "resolved", "by mistake")
    app = workspace("analyst")
    app.date_input[0].set_value((date(2020, 1, 1), date(2020, 1, 2))).run()  # no calls
    (submit,) = [b for b in app.button if b.label == "Update status"]
    submit.click().run()  # a closed incident can only be opened
    assert story.incident(incident)[0] == "open"


def test_dashboard_shows_moves_deferrals_and_withdrawals(story):
    w = story
    incident = w.agent_incident()
    ((finding,),) = w.rows(
        "SELECT finding_id FROM findings WHERE detector_id='CLD-002'"
    )
    w.execute(
        "UPDATE incident_findings SET move_count=2,deferred_entity_id='agent:other',"
        "deferred_reason='r',deferred_at='2026-12-01T00:00:00' WHERE finding_id=?",
        (finding,),
    )
    w.execute(
        "UPDATE findings SET retracted_at='2026-12-01T00:00:00',retraction_reason='mapping lost' "
        "WHERE finding_id=?",
        (finding,),
    )
    w.execute(
        "INSERT INTO incident_links VALUES('INC-old',?,'re_attributed_to',?,'r','correlation','t')",
        (incident, finding),
    )
    app = workspace("analyst")
    shown = text(app)
    assert "Moved between incidents 2 time(s)" in shown
    assert "Now attributed to agent:other, but kept here" in shown
    assert "Withdrawn 2026-12-01T00:00:00 UTC: mapping lost" in shown
    (links,) = [d.value for d in app.dataframe if "link" in d.value.columns]
    assert list(links["link"]) == ["moved here from"]


def test_dashboard_triage_needs_the_scope(story, monkeypatch):
    from dashboard import auth

    app = workspace("analyst")
    (severity,) = [s for s in app.selectbox if s.label == "Severity"]
    severity.set_value("low")
    (why,) = [t for t in app.text_input if t.label == "Reason for the new severity"]
    why.set_value("test account")
    (submit,) = [b for b in app.button if b.label == "Change severity"]
    submit.click().run()
    assert story.incident(story.agent_incident()) == ("open", "low")
    roles = auth.load_roles()
    monkeypatch.setattr(auth, "load_roles", lambda: {**roles, "scopes": {}})
    app = workspace("analyst")
    assert "can read incidents but not change them" in text(app)
    assert not {"Update status", "Change severity", "Prepare export"} & {
        b.label for b in app.button
    }
