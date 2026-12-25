"""Incidents (M4): related findings grouped into one investigation per agent or AWS principal.

correlation/engine.py groups them; this module triages and reads them.

A finding joins the agent's active incident when it starts within
``window_minutes`` of that incident's last activity; otherwise a medium or high
finding opens a new one. Low findings (novel sequences) never open an incident
on their own, but join an active one as context. Incidents are triaged by people
(open -> investigating -> resolved / false_positive), with every change recorded.
A resolved incident reopens when one of its findings is detected again after the
resolution: the fix did not hold. A false positive stays closed: someone judged
that exact behaviour benign.
"""

from __future__ import annotations

import json
import sqlite3
from datetime import datetime, timezone

from reporting.db import connect, connect_readonly

RANK = {"low": 1, "medium": 2, "high": 3, "critical": 4}
ACTIVE = ("open", "investigating")
CLOSED = ("resolved", "false_positive")
COMPONENTS = ("detection", "correlation")  # history actors that are not people
TRANSITIONS = {
    "open": {"investigating", "resolved", "false_positive"},
    "investigating": {"open", "resolved", "false_positive"},
    "resolved": {"open"},
    "false_positive": {"open"},
}
ALERT_TIER = {  # notification tiers
    "critical": "Critical",
    "high": "High",
    "medium": "Moderate",
    "low": "Low",
}

# First response per rule, shown on the incident and sent with its alert.
RESPONSE = {
    "AGT-001": "Confirm whether the call was expected; if not, suspend the agent's credentials and review the inputs it acted on.",
    "AGT-002": "Pin or roll back the MCP server and read the changed tool definition for injected instructions before re-approving it.",
    "AGT-003": "Renew or revoke the delegation in IAM governance; block the agent until its owner confirms.",
    "AGT-004": "Review the failed calls for probing; pause or rate-limit the agent.",
    "AGT-005": "Treat as possible exfiltration: list the records read, check the external destination, and cut the agent's data access.",
    "AGT-006": "Look for a runaway loop: pause the agent and inspect its latest executions.",
    "AGT-008": "Investigate sensitive-read volume, identify affected records and executions, and verify the workload and access scope.",
    "CLD-001": "Check that this call was meant to touch so many resources, and what else the session did.",
    "CLD-002": "Confirm the IAM change was planned. If not, undo it and end the role's sessions.",
    "CLD-003": "Remove the admin rights unless they were approved, then check what was done with them.",
    "CLD-004": "Find out who used the role. If it was not the agent's launcher, end the role's sessions and review its trust policy.",
    "AGT-007": "Review the new tool sequence with the agent owner; approve it as normal or escalate.",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def entity_of(name: str) -> str:
    """The entity behind an agent ID; AWS principals already are entity IDs."""
    prefixes = ("aws-role:", "aws-user:", "aws-root:", "aws-service:", "aws-other:")
    return name if name.startswith(prefixes) else f"agent:{name}"


def name_of(entity_id: str) -> str:
    return entity_id.removeprefix("agent:")


def alert_brief(incident: dict, rules: list[str]) -> dict:
    """The shape reporting.notifications sends for pipeline briefs."""
    entity = incident["entity_id"]
    kind = "Agent" if entity.startswith("agent:") else "Cloud"
    return {
        "Severity": ALERT_TIER[incident["severity"]],
        "Executive Summary": f"{kind} incident {incident['incident_id']} for {name_of(entity)}: {incident['title']}",
        "Recommended Actions": [RESPONSE[r] for r in rules if r in RESPONSE],
        "Confidence Level": incident.get("confidence", "unknown").capitalize(),
        "Estimated Financial Exposure": f"N/A ({kind.lower()} security incident)",
        "Signal Summary": {
            "incident": incident["incident_id"],
            "rules": ", ".join(rules),
        },
    }


def _history(c, incident_id, old, new, actor, reason) -> None:
    from correlation.engine import add_history

    # A person whose name is a component's would make their triage look automatic.
    actor = f"user:{actor}" if actor in COMPONENTS else actor
    add_history(c, "incident_history", incident_id, old, new, actor, reason, _now())


def set_status(
    incident_id: str, status: str, actor: str, reason: str = "", db=None
) -> None:
    """Move an incident through triage. Closing requires a reason; stale edits are refused."""
    from correlation.owner import lock_incidents

    if status in CLOSED and not reason.strip():
        raise ValueError("a reason is required to close an incident")
    c = connect(db)
    try:
        with c:
            lock_incidents(c)  # correlation may be moving this incident's findings
            row = c.execute(
                "SELECT status FROM incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
            if not row:
                raise KeyError(f"unknown incident {incident_id!r}")
            old = row[0]
            if status not in TRANSITIONS.get(old, set()):
                raise ValueError(f"transition {old!r} -> {status!r} is not allowed")
            cur = c.execute(
                "UPDATE incidents SET status=?,alerted_severity=CASE WHEN ?='open' "
                "THEN NULL ELSE alerted_severity END WHERE incident_id=? AND status=?",
                (status, status, incident_id, old),
            )
            if cur.rowcount != 1:
                raise ValueError(
                    f"{incident_id} changed concurrently; reload and retry"
                )
            _history(c, incident_id, old, status, actor, reason)
    finally:
        c.close()


def set_severity(
    incident_id: str, severity: str, actor: str, reason: str, db=None
) -> None:
    """An analyst's own severity. It holds until something worse than before is found."""
    from correlation.owner import lock_incidents

    if severity not in RANK or not reason.strip():
        raise ValueError("a known severity and a reason are required")
    c = connect(db)
    try:
        with c:
            lock_incidents(c)
            row = c.execute(
                "SELECT status,severity FROM incidents WHERE incident_id=?",
                (incident_id,),
            ).fetchone()
            if not row:
                raise KeyError(f"unknown incident {incident_id!r}")
            if row[0] not in ACTIVE:
                raise ValueError("only an active incident's severity can change")
            c.execute(
                "UPDATE incidents SET severity=? WHERE incident_id=?",
                (severity, incident_id),
            )
            note = f"severity {row[1]} -> {severity}: {reason}"
            _history(c, incident_id, row[0], row[0], actor, note)
    finally:
        c.close()


# -- read-only, for the dashboard ------------------------------------------------


def _rows(c, sql, args=()) -> list[dict]:
    cur = c.execute(sql, args)
    cols = [d[0] for d in cur.description]
    return [dict(zip(cols, r)) for r in cur.fetchall()]


def open_incidents_by_agent(db=None) -> dict[str, int]:
    c = connect_readonly(db)
    if c is None:
        return {}
    try:
        return {
            name_of(entity): n
            for entity, n in c.execute(
                "SELECT entity_id, count(*) FROM incidents WHERE status IN (?,?) GROUP BY entity_id",
                ACTIVE,
            ).fetchall()
        }
    except sqlite3.OperationalError:
        return {}
    finally:
        c.close()


def list_incidents(
    db=None, agent_id: str | None = None, *, page: int = 0, size: int | None = None
) -> list[dict]:
    c = connect_readonly(db)
    if c is None:
        return []
    try:
        where, args = (
            ("WHERE entity_id=? ", (entity_of(agent_id),)) if agent_id else ("", ())
        )
        # SQL identifiers here are code constants; every value is a bound parameter.
        sql = (
            f"SELECT * FROM incidents {where}ORDER BY last_seen DESC, incident_id DESC"  # nosec B608
        )
        if size is not None:
            size = max(1, min(size, 500))
            sql += " LIMIT ? OFFSET ?"
            args = (*args, size, max(0, page) * size)
        return [{**r, "agent_id": name_of(r["entity_id"])} for r in _rows(c, sql, args)]
    except sqlite3.OperationalError:  # detection has not created incidents yet
        return []
    finally:
        c.close()


def _cloud_events(c, refs: list[dict]) -> list[dict]:
    """The stored CloudTrail events behind a finding that retention has not removed."""
    out = []
    for r in refs:
        row = c.execute(
            "SELECT payload FROM cloud_verified_events WHERE recipient_account_id=? AND event_id=?",
            (r["account"], r["event_id"]),
        ).fetchone()
        if row:
            e = json.loads(row[0])
            out.append(
                {
                    "time": e["event_time_utc"][:19],
                    "call": f"{e['cloudtrail']['event_source']} {e['action']}",
                    "principal": e["principal"]["entity_id"],
                    "session": e["principal"]["session_name"],
                    "source_ip": e["source_ip"],
                }
            )
    return out


def incident_detail(incident_id: str, db=None) -> dict | None:
    """The incident, its findings (with rule and blueprint versions) and its status history."""
    c = connect_readonly(db)
    if c is None:
        return None
    try:
        inc = _rows(c, "SELECT * FROM incidents WHERE incident_id=?", (incident_id,))
        if not inc:
            return None
        findings = _rows(
            c,
            "SELECT f.*, f.detector_id AS rule_id, f.detector_version AS rule_version, "
            "f.event_time AS first_seen, f.last_event_time AS last_seen, a.execution_ids, "
            "e.evaluated_count AS total_evidence_count, i.level, i.rationale, "
            "i.deferred_entity_id FROM findings f "
            "JOIN incident_findings i ON i.finding_id=f.finding_id "
            "LEFT JOIN agent_findings a ON a.finding_id=f.finding_id "
            "LEFT JOIN agent_finding_evidence_counts e ON e.finding_id=f.finding_id "
            "WHERE i.incident_id=? ORDER BY f.event_time",
            (incident_id,),
        )
        for f in findings:
            refs = json.loads(f["evidence_refs"])
            f["evidence_event_ids"] = [r["event_id"] for r in refs]
            f["execution_ids"] = json.loads(f["execution_ids"] or "[]")
            f["response"] = RESPONSE.get(f["rule_id"], "")
            f["cloud_events"] = _cloud_events(c, refs) if f["domain"] == "cloud" else []
        history = _rows(
            c,
            "SELECT * FROM incident_history WHERE incident_id=? ORDER BY id",
            (incident_id,),
        )
        confidence = min(
            (
                f["confidence"]
                for f in findings
                if not f["retracted_at"]
                and f["severity"]
                == ("high" if inc[0]["severity"] == "critical" else inc[0]["severity"])
            ),
            key=lambda value: {"low": 0, "medium": 1, "high": 2}.get(value, -1),
            default="unknown",
        )
        return {
            **inc[0],
            "agent_id": name_of(inc[0]["entity_id"]),
            "confidence": confidence,
            "findings": findings,
            "history": history,
        }
    except sqlite3.OperationalError:
        return None
    finally:
        c.close()
