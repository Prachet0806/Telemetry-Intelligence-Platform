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

from reporting.db import connect, connect_readonly, rows_as_dicts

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
    """The entity behind an agent ID; entity IDs are returned as they are."""
    prefixes = (
        "agent:",
        "aws-role:",
        "aws-user:",
        "aws-root:",
        "aws-service:",
        "aws-other:",
    )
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


# -- read-only, for the dashboard and the API -------------------------------------


def _not_created(exc: sqlite3.OperationalError) -> bool:
    """Detection has not made its tables yet. Any other failure must not look like "no incidents"."""
    return "no such" in str(exc) or "does not exist" in str(exc)


def _select(db, sql: str, args=()) -> list[dict]:
    """Rows, or none while there is no database or detection has not created its tables."""
    c = connect_readonly(db)
    if c is None:
        return []
    try:
        return rows_as_dicts(c.execute(sql, args))
    except sqlite3.OperationalError as exc:
        if not _not_created(exc):
            raise
        return []
    finally:
        c.close()


def _page(page: int, size: int) -> tuple[int, int]:
    size = max(1, min(size, 500))
    return size, max(0, page) * size


def incident_owner(db=None) -> str:
    """Who groups findings (correlation/owner.py)."""
    rows = _select(db, "SELECT owner FROM incident_owner WHERE id=1")
    return rows[0]["owner"] if rows else "detection"


def open_incidents_by_agent(db=None) -> dict[str, int]:
    return {
        name_of(r["entity_id"]): r["n"]
        for r in _select(
            db,
            "SELECT entity_id,COUNT(*) AS n FROM incidents WHERE status IN (?,?) GROUP BY entity_id",
            ACTIVE,
        )
    }


def list_incidents(
    db=None,
    agent_id: str | None = None,
    *,
    status: str | None = None,
    page: int = 0,
    size: int | None = None,
) -> list[dict]:
    """``status``: one of them, or "active" for the ones still being worked on."""
    where: list[str] = []
    args: list = []
    if agent_id:
        where.append("entity_id=?")
        args.append(entity_of(agent_id))
    if status:
        wanted = ACTIVE if status == "active" else (status,)
        where.append(f"status IN ({','.join('?' * len(wanted))})")
        args.extend(wanted)
    # SQL identifiers here are code constants; every value is a bound parameter.
    sql = (
        f"SELECT * FROM incidents {'WHERE ' if where else ''}{' AND '.join(where)} "  # nosec B608
        "ORDER BY last_seen DESC, incident_id DESC"
    )
    if size is not None:
        sql += " LIMIT ? OFFSET ?"
        args.extend(_page(page, size))
    return [{**r, "agent_id": name_of(r["entity_id"])} for r in _select(db, sql, args)]


def list_entities(db=None) -> list[dict]:
    """Every agent and AWS principal with a finding, the ones needing attention first."""
    entities = {
        r["entity_id"]: {**r, "active_incidents": 0, "worst_active_severity": None}
        for r in _select(
            db,
            "SELECT entity_id,COUNT(*) AS findings,MIN(event_time) AS first_seen,"
            "MAX(last_event_time) AS last_seen FROM findings WHERE retracted_at IS NULL "
            "GROUP BY entity_id",
        )
    }
    for r in _select(
        db,
        "SELECT entity_id,severity,first_seen,last_seen FROM incidents WHERE status IN (?,?)",
        ACTIVE,
    ):
        e = entities.setdefault(
            r["entity_id"],
            {  # its findings were attributed to someone else, and triage kept them here
                "entity_id": r["entity_id"],
                "findings": 0,
                "first_seen": r["first_seen"],
                "last_seen": r["last_seen"],
                "active_incidents": 0,
                "worst_active_severity": None,
            },
        )
        e["active_incidents"] += 1
        e["worst_active_severity"] = max(
            e["worst_active_severity"], r["severity"], key=lambda s: RANK.get(s, 0)
        )
    return sorted(
        entities.values(),
        key=lambda e: (-RANK.get(e["worst_active_severity"], 0), e["entity_id"]),
    )


_FINDING = (
    "SELECT f.finding_id,f.domain,f.detector_id,f.detector_version,f.title,f.reason,f.severity,"
    "f.confidence,f.entity_id,f.principal_entity_id,f.blueprint_version,f.event_time,"
    "f.last_event_time,f.detected_at,f.attribution_state,f.attribution_reason,f.retracted_at,"
    "f.retraction_reason,f.attributes,m.incident_id,m.level,m.rationale,m.matched_finding_id,"
    "m.move_count,m.deferred_entity_id,m.deferred_reason,m.deferred_at "
    "FROM findings f LEFT JOIN incident_findings m ON m.finding_id=f.finding_id"
)


def list_findings(
    db=None, entity_id: str | None = None, *, page: int = 0, size: int = 100
) -> list[dict]:
    """Newest first, withdrawn ones and those outside any incident included."""
    where, args = (
        (" WHERE f.entity_id=?", [entity_of(entity_id)]) if entity_id else ("", [])
    )
    rows = _select(
        db,
        f"{_FINDING}{where} ORDER BY f.last_event_time DESC,f.finding_id LIMIT ? OFFSET ?",
        (*args, *_page(page, size)),
    )
    return [{**r, "attributes": json.loads(r["attributes"])} for r in rows]


def finding_detail(finding_id: str, db=None) -> dict | None:
    """The finding, where it is grouped and why, and every change to its attribution."""
    rows = _select(db, f"{_FINDING} WHERE f.finding_id=?", (finding_id,))
    if not rows:
        return None
    history = _select(
        db,
        "SELECT field,old_value,new_value,actor,reason,changed_at FROM finding_history "
        "WHERE finding_id=? ORDER BY id",
        (finding_id,),
    )
    return {
        **rows[0],
        "attributes": json.loads(rows[0]["attributes"]),
        "history": history,
    }


def finding_evidence(finding_id: str, log_path, db=None) -> dict | None:
    """The stored events behind a finding. ``missing``: listed, but removed by retention or in
    another log. ``total``: how many it rests on, which can be more than it lists."""
    from detection.store import evidence_events

    rows = _select(
        db,
        "SELECT f.domain,f.evidence_refs,f.attributes,e.evaluated_count FROM findings f "
        "LEFT JOIN agent_finding_evidence_counts e ON e.finding_id=f.finding_id "
        "WHERE f.finding_id=?",
        (finding_id,),
    )
    if not rows:
        return None
    (f,) = rows
    refs = json.loads(f["evidence_refs"])
    if f["domain"] == "cloud":
        found = [
            r["payload"]
            for ref in refs
            for r in _select(
                db,
                "SELECT payload FROM cloud_verified_events "
                "WHERE recipient_account_id=? AND event_id=?",
                (ref["account"], ref["event_id"]),
            )
        ]
        events = [json.loads(payload) for payload in found]
        total = json.loads(f["attributes"]).get("event_count")
    else:
        events = evidence_events(log_path, [r["event_id"] for r in refs], db)
        total = f["evaluated_count"]
    return {
        "events": events,
        "missing": len(refs) - len(events),
        "total": max(total or 0, len(refs)),
    }


def _select_on(c, sql, args=()) -> list[dict]:
    return rows_as_dicts(c.execute(sql, args))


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
    """The incident, its findings (with rule and blueprint versions), what moved in or out of it,
    and its status history."""
    c = connect_readonly(db)
    if c is None:
        return None
    try:
        inc = _select_on(
            c, "SELECT * FROM incidents WHERE incident_id=?", (incident_id,)
        )
        if not inc:
            return None
        findings = _select_on(
            c,
            "SELECT f.*, f.detector_id AS rule_id, f.detector_version AS rule_version, "
            "f.event_time AS first_seen, f.last_event_time AS last_seen, a.execution_ids, "
            "e.evaluated_count AS total_evidence_count, i.level, i.rationale, "
            "i.matched_finding_id, i.move_count, i.deferred_entity_id, i.deferred_reason, "
            "i.deferred_at FROM findings f "
            "JOIN incident_findings i ON i.finding_id=f.finding_id "
            "LEFT JOIN agent_findings a ON a.finding_id=f.finding_id "
            "LEFT JOIN agent_finding_evidence_counts e ON e.finding_id=f.finding_id "
            "WHERE i.incident_id=? ORDER BY f.event_time",
            (incident_id,),
        )
        for f in findings:
            refs = json.loads(f.pop("evidence_refs"))
            f["attributes"] = json.loads(f["attributes"])
            f["provenance"] = json.loads(f["provenance"])
            f["evidence_event_ids"] = [r["event_id"] for r in refs]
            f["execution_ids"] = json.loads(f["execution_ids"] or "[]")
            f["response"] = RESPONSE.get(f["rule_id"], "")
            f["cloud_events"] = _cloud_events(c, refs) if f["domain"] == "cloud" else []
            f["history"] = _select_on(
                c,
                "SELECT field,old_value,new_value,actor,reason,changed_at FROM finding_history "
                "WHERE finding_id=? ORDER BY id",
                (f["finding_id"],),
            )
        links = _select_on(
            c,
            "SELECT from_id,to_id,kind,finding_id,reason,actor,created_at FROM incident_links "
            "WHERE from_id=? OR to_id=? ORDER BY created_at,finding_id",
            (incident_id, incident_id),
        )
        history = _select_on(
            c,
            "SELECT * FROM incident_history WHERE incident_id=? ORDER BY id",
            (incident_id,),
        )
        worst = inc[0][
            "computed_severity"
        ]  # an analyst's severity has no findings behind it
        confidence = min(
            (
                f["confidence"]
                for f in findings
                if not f["retracted_at"]
                and f["severity"] == {"critical": "high"}.get(worst, worst)
            ),
            key=lambda value: {"low": 0, "medium": 1, "high": 2}.get(value, -1),
            default="unknown",
        )
        return {
            **inc[0],
            "agent_id": name_of(inc[0]["entity_id"]),
            "confidence": confidence,
            "findings": findings,
            "links": links,
            "history": history,
        }
    except sqlite3.OperationalError as exc:
        if not _not_created(exc):
            raise
        return None
    finally:
        c.close()
