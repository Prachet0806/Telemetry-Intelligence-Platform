"""Incidents (M4): related findings grouped into one investigation per agent.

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

import hashlib
import sqlite3
from datetime import datetime, timedelta, timezone

from detection.blueprints import parse_time
from reporting.db import connect, connect_readonly, table_names

SCHEMA = """
CREATE TABLE IF NOT EXISTS agent_incident_mutex(id INTEGER PRIMARY KEY);
INSERT INTO agent_incident_mutex VALUES(1) ON CONFLICT DO NOTHING;
CREATE TABLE IF NOT EXISTS agent_incidents(
    incident_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, status TEXT NOT NULL,
    severity TEXT NOT NULL, title TEXT NOT NULL, opened_at TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, alerted_severity TEXT);
CREATE TABLE IF NOT EXISTS agent_incident_findings(
    finding_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL);
CREATE TABLE IF NOT EXISTS agent_incident_history(
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, old_status TEXT,
    new_status TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);
"""

RANK = {"low": 1, "medium": 2, "high": 3}
ACTIVE = ("open", "investigating")
TRANSITIONS = {
    "open": {"investigating", "resolved", "false_positive"},
    "investigating": {"open", "resolved", "false_positive"},
    "resolved": {"open"},
    "false_positive": {"open"},
}
ALERT_TIER = {"high": "High", "medium": "Moderate", "low": "Low"}  # notification tiers

# First response per rule, shown on the incident and sent with its alert.
RESPONSE = {
    "AGT-001": "Confirm whether the call was expected; if not, suspend the agent's credentials and review the inputs it acted on.",
    "AGT-002": "Pin or roll back the MCP server and read the changed tool definition for injected instructions before re-approving it.",
    "AGT-003": "Renew or revoke the delegation in IAM governance; block the agent until its owner confirms.",
    "AGT-004": "Review the failed calls for probing; pause or rate-limit the agent.",
    "AGT-005": "Treat as possible exfiltration: list the records read, check the external destination, and cut the agent's data access.",
    "AGT-006": "Look for a runaway loop: pause the agent and inspect its latest executions.",
    "AGT-008": "Investigate sensitive-read volume, identify affected records and executions, and verify the workload and access scope.",
    "AGT-007": "Review the new tool sequence with the agent owner; approve it as normal or escalate.",
}


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _history(c, incident_id, old, new, actor, reason) -> None:
    c.execute(
        "INSERT INTO agent_incident_history(incident_id,old_status,new_status,actor,reason,changed_at) "
        "VALUES(?,?,?,?,?,?)",
        (incident_id, old, new, str(actor)[:128], str(reason)[:1000], _now()),
    )


def correlate(db=None, window_minutes: int = 60) -> list[dict]:
    """Attach unassigned findings to incidents and refresh active incidents.

    Returns the active incidents whose severity rose above what was last alerted,
    so the caller can alert once per incident per severity level.
    """
    window = timedelta(minutes=window_minutes)
    c = connect(db, SCHEMA)
    try:
        with c:
            c.execute("UPDATE agent_incident_mutex SET id=1 WHERE id=1")
            rows = c.execute(
                "SELECT f.finding_id, f.agent_id, f.severity, f.first_seen FROM agent_findings f "
                "LEFT JOIN agent_incident_findings i ON i.finding_id = f.finding_id "
                "WHERE i.finding_id IS NULL ORDER BY f.first_seen"
            ).fetchall()
            for finding_id, agent, severity, first_seen in rows:
                start = parse_time(first_seen)
                # Low context can precede the opening finding within its correlation window.
                latest_start = (
                    (start + window).isoformat() if severity == "low" else first_seen
                )
                active = c.execute(
                    "SELECT incident_id, last_seen FROM agent_incidents WHERE agent_id=? AND status IN (?,?) AND first_seen<=? "
                    "ORDER BY last_seen DESC LIMIT 1",
                    (agent, *ACTIVE, latest_start),
                ).fetchone()
                if active and start <= parse_time(active[1]) + window:
                    incident_id = active[0]
                elif RANK.get(severity, 0) >= RANK["medium"]:
                    incident_id = (
                        "INC-" + hashlib.sha256(finding_id.encode()).hexdigest()[:10]
                    )
                    c.execute(
                        "INSERT INTO agent_incidents VALUES(?,?,?,?,?,?,?,?,NULL)",
                        (
                            incident_id,
                            agent,
                            "open",
                            severity,
                            "",
                            _now(),
                            first_seen,
                            first_seen,
                        ),
                    )
                    _history(
                        c,
                        incident_id,
                        None,
                        "open",
                        "detection",
                        f"opened by finding {finding_id}",
                    )
                else:
                    continue  # low on its own: stays a finding until an incident needs the context
                c.execute(
                    "INSERT INTO agent_incident_findings VALUES(?,?)",
                    (finding_id, incident_id),
                )
                _refresh(
                    c, incident_id
                )  # later findings in this batch compare against fresh last_seen

            # A finding re-detected after its incident was resolved reopens it (and re-alerts).
            for incident_id, finding_id in c.execute(
                "SELECT n.incident_id, MIN(f.finding_id) FROM agent_incidents n "
                "JOIN agent_incident_findings i ON i.incident_id = n.incident_id "
                "JOIN agent_findings f ON f.finding_id = i.finding_id "
                "WHERE n.status = 'resolved' AND f.detected_at >= "
                "(SELECT MAX(changed_at) FROM agent_incident_history h WHERE h.incident_id = n.incident_id) "
                "GROUP BY n.incident_id"
            ).fetchall():
                c.execute(
                    "UPDATE agent_incidents SET status='open', alerted_severity=NULL WHERE incident_id=?",
                    (incident_id,),
                )
                _history(
                    c,
                    incident_id,
                    "resolved",
                    "open",
                    "detection",
                    f"finding {finding_id} detected again after resolution",
                )

            # Findings merged in later runs can extend an incident already open.
            for (incident_id,) in c.execute(
                "SELECT incident_id FROM agent_incidents WHERE status IN (?,?)", ACTIVE
            ).fetchall():
                _refresh(c, incident_id)

            to_alert = []
            for row in c.execute(
                "SELECT incident_id, agent_id, severity, title, alerted_severity FROM agent_incidents "
                "WHERE status IN (?,?)",
                ACTIVE,
            ).fetchall():
                if RANK.get(row[2], 0) > RANK.get(row[4] or "", 0):
                    generation = c.execute(
                        "SELECT MAX(id) FROM agent_incident_history WHERE incident_id=? "
                        "AND new_status='open' AND old_status IN ('resolved','false_positive')",
                        (row[0],),
                    ).fetchone()[0]
                    to_alert.append(
                        {
                            **dict(
                                zip(
                                    ("incident_id", "agent_id", "severity", "title"),
                                    row[:4],
                                )
                            ),
                            "alert_generation": generation,
                        }
                    )
            return to_alert
    finally:
        c.close()


def _refresh(c, incident_id: str) -> None:
    rows = c.execute(
        "SELECT f.severity, f.title, f.rule_id, f.first_seen, f.last_seen FROM agent_findings f "
        "JOIN agent_incident_findings i ON i.finding_id = f.finding_id WHERE i.incident_id=?",
        (incident_id,),
    ).fetchall()
    if not rows:
        return
    top = max(rows, key=lambda r: (RANK.get(r[0], 0), r[3]))
    rules = sorted({r[2] for r in rows})
    title = top[1] + (
        f" (+{len(rules) - 1} more rule{'s' if len(rules) > 2 else ''})"
        if len(rules) > 1
        else ""
    )
    c.execute(
        "UPDATE agent_incidents SET severity=?, title=?, first_seen=?, last_seen=? WHERE incident_id=?",
        (top[0], title, min(r[3] for r in rows), max(r[4] for r in rows), incident_id),
    )


def mark_alerted(incident_id: str, severity: str, db=None) -> None:
    c = connect(db, SCHEMA)
    try:
        with c:
            c.execute(
                "UPDATE agent_incidents SET alerted_severity=? WHERE incident_id=? "
                "AND (alerted_severity IS NULL OR alerted_severity=? OR "
                "(?='high' AND alerted_severity='medium'))",
                (severity, incident_id, severity, severity),
            )
    finally:
        c.close()


def alert_brief(incident: dict, rules: list[str]) -> dict:
    """The shape reporting.notifications sends for pipeline briefs."""
    return {
        "Severity": ALERT_TIER[incident["severity"]],
        "Executive Summary": f"Agent incident {incident['incident_id']} for {incident['agent_id']}: {incident['title']}",
        "Recommended Actions": [RESPONSE[r] for r in rules if r in RESPONSE],
        "Confidence Level": incident.get("confidence", "unknown").capitalize(),
        "Estimated Financial Exposure": "N/A (agent security incident)",
        "Signal Summary": {
            "incident": incident["incident_id"],
            "rules": ", ".join(rules),
        },
    }


def set_status(
    incident_id: str, status: str, actor: str, reason: str = "", db=None
) -> None:
    """Move an incident through triage. Closing requires a reason; stale edits are refused."""
    if status in ("resolved", "false_positive") and not reason.strip():
        raise ValueError("a reason is required to close an incident")
    c = connect(db, SCHEMA)
    try:
        with c:
            row = c.execute(
                "SELECT status FROM agent_incidents WHERE incident_id=?", (incident_id,)
            ).fetchone()
            if not row:
                raise KeyError(f"unknown incident {incident_id!r}")
            old = row[0]
            if status not in TRANSITIONS.get(old, set()):
                raise ValueError(f"transition {old!r} -> {status!r} is not allowed")
            cur = c.execute(
                "UPDATE agent_incidents SET status=?,alerted_severity=CASE WHEN ?='open' "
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
        return dict(
            c.execute(
                "SELECT agent_id, count(*) FROM agent_incidents WHERE status IN (?,?) GROUP BY agent_id",
                ACTIVE,
            ).fetchall()
        )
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
        where, args = ("WHERE agent_id=? ", (agent_id,)) if agent_id else ("", ())
        # SQL identifiers here are code constants; every value is a bound parameter.
        sql = f"SELECT * FROM agent_incidents {where}ORDER BY last_seen DESC, incident_id DESC"  # nosec B608
        if size is not None:
            size = max(1, min(size, 500))
            sql += " LIMIT ? OFFSET ?"
            args = (*args, size, max(0, page) * size)
        return _rows(c, sql, args)
    except sqlite3.OperationalError:  # detection has not created incidents yet
        return []
    finally:
        c.close()


def incident_detail(incident_id: str, db=None) -> dict | None:
    """The incident, its findings (with rule and blueprint versions) and its status history."""
    import json

    c = connect_readonly(db)
    if c is None:
        return None
    try:
        inc = _rows(
            c, "SELECT * FROM agent_incidents WHERE incident_id=?", (incident_id,)
        )
        if not inc:
            return None
        findings = _rows(
            c,
            "SELECT f.* FROM agent_findings f JOIN agent_incident_findings i ON i.finding_id=f.finding_id "
            "WHERE i.incident_id=? ORDER BY f.first_seen",
            (incident_id,),
        )
        if "agent_finding_evidence_counts" in table_names(c):
            counts = dict(
                c.execute(
                    "SELECT e.finding_id,e.evaluated_count FROM agent_finding_evidence_counts e "
                    "JOIN agent_incident_findings i ON e.finding_id=i.finding_id WHERE i.incident_id=?",
                    (incident_id,),
                ).fetchall()
            )
        else:
            counts = {}
        for f in findings:
            f["total_evidence_count"] = counts.get(f["finding_id"])
            f["evidence_event_ids"] = json.loads(f["evidence_event_ids"])
            f["execution_ids"] = json.loads(f["execution_ids"])
            f["response"] = RESPONSE.get(f["rule_id"], "")
        history = _rows(
            c,
            "SELECT * FROM agent_incident_history WHERE incident_id=? ORDER BY id",
            (incident_id,),
        )
        confidence = min(
            (f["confidence"] for f in findings if f["severity"] == inc[0]["severity"]),
            key=lambda value: {"low": 0, "medium": 1, "high": 2}.get(value, -1),
            default="unknown",
        )
        return {
            **inc[0],
            "confidence": confidence,
            "findings": findings,
            "history": history,
        }
    except sqlite3.OperationalError:
        return None
    finally:
        c.close()
