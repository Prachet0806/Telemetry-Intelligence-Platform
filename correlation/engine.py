"""Group findings into incidents (docs/contracts.md, sections 4, 7 and 10).

One finding has one owning incident, and an incident is about one entity: an agent or an AWS
principal. The caller holds the incident mutex and one transaction around the whole run. All
input is read first, and the same input from the same state always gives the same result.

shortcut: every retained finding and incident is read into memory; read only active incidents
and recent findings when that takes more than a few seconds.
"""

from __future__ import annotations

import hashlib
import json
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from typing import Any

from detection.blueprints import parse_time
from detection.incidents import (
    ACTIVE,
    CLOSED,
    COMPONENTS,
    RANK,
    alert_brief,
)
from reporting.alert_outbox import enqueue_alert
from reporting.db import rows_as_dicts
from reporting.notifications import should_alert

_MEMBER = (
    "finding_id",
    "incident_id",
    "level",
    "rationale",
    "matched_finding_id",
    "host_session",
    "binding_version",
    "move_count",
    "deferred_entity_id",
    "deferred_reason",
    "deferred_at",
)
_JOIN = ("level", "rationale", "matched_finding_id")


def _rank(severity: str | None) -> int:
    return RANK.get(severity or "", 0)


def _strength(f: dict) -> tuple:
    return _rank(f["severity"]), f["at"], f["finding_id"]


def _attack(a: dict, c: dict) -> bool:
    """A high agent finding, and a high cloud finding in the same proven session. The role need
    not be approved. CLD-004 says how a role was used, not that harm was done, so it isn't enough.
    """
    return (
        (a["domain"], c["domain"]) == ("agent", "cloud")
        and min(_rank(a["severity"]), _rank(c["severity"])) >= RANK["high"]
        and c["detector_id"] != "CLD-004"
        and bool(set(a["sessions"]) & set(c["sessions"]))
    )


class Engine:
    """``cross``: also correlate cloud findings. ``shadow``: write the shadow tables instead."""

    def __init__(
        self,
        conn,
        *,
        cross: bool,
        shadow: bool = False,
        window: timedelta,
        now: datetime,
        alert_config: dict | None,
    ):
        self.conn, self.cross, self.shadow = conn, cross, shadow
        self.window, self.stamp = window, now.isoformat()
        self.alert_config = alert_config
        self.actor = "correlation" if cross else "detection"
        prefix = "shadow_" if shadow else ""
        self.incidents_table = f"{prefix}incidents"
        self.members_table = f"{prefix}incident_findings"
        self.history_table = f"{prefix}incident_history"
        self.links_table = f"{prefix}incident_links"
        self.moved_from: dict[str, str] = {}
        self.stats: dict[str, Any] = {
            "escalated": 0,
            "alerts": 0,
            "moved": 0,
            "deferred": 0,
        }

    # Table names are constants chosen above; every value is a bound parameter.
    def _all(self, sql: str, args=()) -> list[dict]:
        return rows_as_dicts(self.conn.execute(sql, args))

    def run(self) -> dict[str, Any]:
        self._load()
        unassigned = [
            f
            for f in self.findings.values()
            if f["finding_id"] not in self.members and not f["retracted_at"]
        ]
        for f in unassigned:
            if f["domain"] == "agent":
                self._assign(f)
        self._reopen()
        if self.cross:
            self._move()
            for f in unassigned:
                if f["domain"] == "cloud":
                    self._assign(f)
            self._resolve_retracted()
        for inc in self._active():
            self._refresh(inc)
        self._alert()
        return self.stats

    # -- input ------------------------------------------------------------------------

    def _load(self) -> None:
        domains = ("agent", "cloud") if self.cross else ("agent", "agent")
        rows = self._all(  # one statement, so one consistent view on both databases
            "SELECT finding_id,domain,detector_id,title,severity,confidence,entity_id,"
            "event_time,last_event_time,detected_at,attribution_state,attribution_reason,"
            "retracted_at,blueprint_version,attributes FROM findings WHERE domain IN (?,?)",
            domains,
        )
        rows.sort(key=lambda f: (parse_time(f["event_time"]), f["finding_id"]))
        self.stats["findings"] = len(rows)
        self.stats["input_sha256"] = hashlib.sha256(
            json.dumps(rows, sort_keys=True).encode()
        ).hexdigest()
        for f in rows:
            f["at"] = parse_time(f["event_time"])
            f["sessions"] = json.loads(f["attributes"]).get("host_sessions", [])
        self.findings = {f["finding_id"]: f for f in rows}
        self.members = {
            m["finding_id"]: m
            for m in self._all(f"SELECT * FROM {self.members_table}")  # nosec B608
        }
        self.incidents = {
            i["incident_id"]: i
            for i in sorted(
                self._all(f"SELECT * FROM {self.incidents_table}"),  # nosec B608
                key=lambda row: row["incident_id"],
            )
        }
        if not self.cross:
            # Incidents with cloud findings wait, untouched, for correlation to own them again.
            mixed = self._all(
                f"SELECT DISTINCT m.incident_id FROM {self.members_table} m "  # nosec B608
                "JOIN findings f ON f.finding_id=m.finding_id WHERE f.domain='cloud'"
            )
            skip = {m["incident_id"] for m in mixed}
            self.incidents = {
                k: i
                for k, i in self.incidents.items()
                if k not in skip and i["entity_id"].startswith("agent:")
            }
        self.by_incident: dict[str, set[str]] = defaultdict(set)
        for m in self.members.values():
            self.by_incident[m["incident_id"]].add(m["finding_id"])
        marks = ",".join("?" * len(COMPONENTS))
        self.triaged = {
            r["incident_id"]
            for r in self._all(
                f"SELECT DISTINCT incident_id FROM {self.history_table} "  # nosec B608
                f"WHERE actor NOT IN ({marks})",
                COMPONENTS,
            )
        }

    def _active(self) -> list[dict]:
        return [i for i in self.incidents.values() if i["status"] in ACTIVE]

    def _in(self, incident_id: str, *, live: bool = True) -> list[dict]:
        found = [
            self.findings[f]
            for f in sorted(self.by_incident[incident_id])
            if f in self.findings
        ]
        return [f for f in found if not (live and f["retracted_at"])]

    # -- joining ----------------------------------------------------------------------

    def _join(self, f: dict, others: list[dict]) -> tuple | None:
        """(level, rationale, matched finding) of a cloud finding among others, or None when it
        must not be with them. Level 1: same session. Level 2: same agent, session unproven."""
        if not others:
            return None, "", None
        if not f["entity_id"].startswith("agent:"):
            return None, "same_principal", None
        host = next(iter(f["sessions"]), None)
        known = {h for o in others for h in o["sessions"]}
        if host and known and host not in known:
            return None
        same = [o for o in others if host in o["sessions"]] if host else []
        pool = same or others
        agents = [o for o in pool if o["domain"] == "agent"]
        matched = max(agents or pool, key=_strength)["finding_id"]
        if not same:
            return 2, "no_known_session" if host else "exclusive_binding", matched
        if f["attribution_state"] == "resolved":
            return 1, "same_session", matched
        return 2, "boundary_violation", matched

    def _candidate(self, f: dict, exclude: str | None = None) -> dict | None:
        """The active incident this finding belongs in, if there is one.

        It must be near in time, or complete an attack in one session: then waiting an hour
        doesn't split it, and the incident becomes critical, so the finding still alerts. The
        incident whose attack it completes comes first, even when another is nearer.
        """
        start, end, best = f["at"], parse_time(f["last_event_time"]), None
        for inc in self._active():
            if inc["entity_id"] != f["entity_id"] or inc["incident_id"] == exclude:
                continue
            first, last = parse_time(inc["first_seen"]), parse_time(inc["last_seen"])
            others = self._in(inc["incident_id"])
            level = 0
            with_agent = any(o["domain"] == "agent" for o in others)
            if f["domain"] == "agent" and with_agent:
                # Low context can precede the opening finding within its correlation window.
                latest = start + self.window if f["severity"] == "low" else start
                near = first <= latest and start <= last + self.window
            else:
                near = first - self.window <= end and start <= last + self.window
            attack = any(_attack(f, o) or _attack(o, f) for o in others)
            if not near and not attack:
                continue
            if f["domain"] == "cloud":
                join = self._join(f, others)
                if join is None:
                    continue
                level = -(join[0] or 3)
            elif not with_agent:
                known = {h for o in others for h in o["sessions"]}
                if f["sessions"] and known and not known & set(f["sessions"]):
                    continue
            key = (attack, level, near, last, inc["incident_id"])
            if best is None or key > best[0]:
                best = (key, inc)
        return best[1] if best else None

    def _assign(self, f: dict) -> None:
        inc = self._candidate(f)
        if inc is None:
            if _rank(f["severity"]) < RANK["medium"]:
                return  # stays a finding until an incident needs the context
            inc = self._open(f, f["finding_id"], f"opened by finding {f['finding_id']}")
        member = dict.fromkeys(_MEMBER)
        member.update(
            finding_id=f["finding_id"],
            incident_id=inc["incident_id"],
            rationale="",
            host_session=next(iter(f["sessions"]), "")
            if f["domain"] == "cloud"
            else "",
            binding_version=f["blueprint_version"] if f["domain"] == "cloud" else None,
            move_count=0,
        )
        self.members[f["finding_id"]] = member
        self.by_incident[inc["incident_id"]].add(f["finding_id"])
        self.conn.execute(
            f"INSERT INTO {self.members_table}({','.join(_MEMBER)}) "  # nosec B608
            f"VALUES({','.join('?' * len(_MEMBER))})",
            tuple(member.values()),
        )
        self._refresh(inc)  # later findings compare against the new times

    def _open(self, f: dict, identity: str, reason: str) -> dict:
        inc = {
            "incident_id": "INC-" + hashlib.sha256(identity.encode()).hexdigest()[:10],
            "entity_id": f["entity_id"],
            "status": "open",
            "severity": f["severity"],
            "title": "",
            "opened_at": self.stamp,
            "first_seen": f["event_time"],
            "last_seen": f["event_time"],
            "alerted_severity": None,
            "computed_severity": f["severity"],
        }
        self.incidents[inc["incident_id"]] = inc
        self.conn.execute(
            f"INSERT INTO {self.incidents_table}({','.join(inc)}) "  # nosec B608
            f"VALUES({','.join('?' * len(inc))})",
            tuple(inc.values()),
        )
        self._history(inc["incident_id"], None, "open", reason)
        return inc

    # -- moving -----------------------------------------------------------------------

    def _move(self) -> None:
        """Follow findings whose attribution changed. A person's incident keeps its findings."""
        for f in list(self.findings.values()):
            member = self.members.get(f["finding_id"])
            inc = self.incidents.get(member["incident_id"]) if member else None
            if member is None or inc is None or f["retracted_at"]:
                continue
            if f["entity_id"] == inc["entity_id"]:
                if member["deferred_entity_id"]:
                    self._update_member(
                        member,
                        deferred_entity_id=None,
                        deferred_reason=None,
                        deferred_at=None,
                    )
                self._update_member(member, **self._attribution(f))
            elif inc["status"] == "open" and inc["incident_id"] not in self.triaged:
                self._move_one(f, member, inc)
            else:
                self._defer(f, member, inc)

    @staticmethod
    def _attribution(f: dict) -> dict:
        if f["domain"] != "cloud":
            return {}
        return {
            "host_session": next(iter(f["sessions"]), ""),
            "binding_version": f["blueprint_version"],
        }

    def _move_one(self, f: dict, member: dict, source: dict) -> None:
        source_id, count = source["incident_id"], member["move_count"] + 1
        target = self._candidate(f, exclude=source_id)
        if target is None:
            # The count makes every move's ID new, also when a finding goes back and forth.
            target = self._open(
                f,
                f"{f['finding_id']}|{f['entity_id']}|{count}",
                f"finding {f['finding_id']} moved from {source_id}",
            )
            # The same finding was already alerted there; only a higher severity is news.
            target["alerted_severity"] = source["alerted_severity"]
            self._update_incident(target, "alerted_severity")
        target_id = target["incident_id"]
        self.by_incident[source_id].discard(f["finding_id"])
        self.by_incident[target_id].add(f["finding_id"])
        self._update_member(
            member,
            incident_id=target_id,
            move_count=count,
            deferred_entity_id=None,
            deferred_reason=None,
            deferred_at=None,
            **self._attribution(f),
        )
        self._link(source_id, target_id, "re_attributed_to", f)
        self.moved_from[target_id] = source_id
        self.stats["moved"] += 1
        self._refresh(target)
        if self._in(source_id):
            self._refresh(source)
        else:
            self._set_status(source, "resolved", f"re-attributed to {target_id}")

    def _defer(self, f: dict, member: dict, inc: dict) -> None:
        if member["deferred_entity_id"] != f["entity_id"]:
            reason = f"finding {f['finding_id']} is now attributed to {f['entity_id']}"
            self._update_member(
                member,
                deferred_entity_id=f["entity_id"],
                deferred_reason=reason,
                deferred_at=self.stamp,
            )
            self._history(
                inc["incident_id"],
                inc["status"],
                inc["status"],
                f"move deferred: {reason}",
            )
            self.stats["deferred"] += 1
        linked = self._all(
            f"SELECT to_id FROM {self.links_table} "  # nosec B608
            "WHERE from_id=? AND finding_id=? AND kind='related_to'",
            (inc["incident_id"], f["finding_id"]),
        )
        entities = {
            self.incidents[x["to_id"]]["entity_id"]
            for x in linked
            if x["to_id"] in self.incidents
        }
        if f["entity_id"] not in entities:
            related = self._candidate(f, exclude=inc["incident_id"])
            if related:
                self._link(inc["incident_id"], related["incident_id"], "related_to", f)

    def _link(self, source: str, target: str, kind: str, f: dict) -> None:
        self.conn.execute(
            f"INSERT INTO {self.links_table}(from_id,to_id,kind,finding_id,reason,actor,created_at) "  # nosec B608
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
            (
                source,
                target,
                kind,
                f["finding_id"],
                f"attributed to {f['entity_id']}",
                self.actor,
                self.stamp,
            ),
        )

    # -- status and severity -------------------------------------------------------------

    def _reopen(self) -> None:
        """A finding detected again after its incident was resolved: the fix did not hold."""
        closed_at = {
            r["incident_id"]: r["closed_at"]
            for r in self._all(
                f"SELECT incident_id,MAX(changed_at) AS closed_at FROM {self.history_table} "  # nosec B608
                "WHERE new_status='resolved' AND COALESCE(old_status,'')<>'resolved' "
                "GROUP BY incident_id"
            )
        }
        for inc in self.incidents.values():
            closed = closed_at.get(inc["incident_id"])
            if inc["status"] != "resolved" or closed is None:
                continue
            again = [
                f["finding_id"]
                for f in self._in(inc["incident_id"])
                if f["detected_at"] >= closed
            ]
            if again:
                inc["alerted_severity"] = None
                self._update_incident(inc, "alerted_severity")
                self._set_status(
                    inc,
                    "open",
                    f"finding {min(again)} detected again after resolution",
                )

    def _resolve_retracted(self) -> None:
        for inc in self._active():
            incident_id = inc["incident_id"]
            if (
                inc["status"] == "open"
                and incident_id not in self.triaged
                and self._in(incident_id, live=False)
                and not self._in(incident_id)
            ):
                self._set_status(inc, "resolved", "all findings retracted")

    def _refresh(self, inc: dict) -> None:
        incident_id = inc["incident_id"]
        every, live = self._in(incident_id, live=False), self._in(incident_id)
        if not live:
            return
        for f in live:
            if f["domain"] == "cloud":
                others = [o for o in live if o is not f]
                join = self._join(f, others) or (None, "sessions_differ", None)
                if f["entity_id"] != inc["entity_id"]:  # its move was deferred
                    join = (None, "attributed_elsewhere", None)
                self._update_member(
                    self.members[f["finding_id"]], **dict(zip(_JOIN, join))
                )
        top = max(live, key=lambda f: (_rank(f["severity"]), f["at"]))
        more = len({f["detector_id"] for f in live}) - 1
        before = dict(inc)
        inc["title"] = top["title"] + (
            f" (+{more} more rule{'s' if more > 1 else ''})" if more else ""
        )
        inc["first_seen"] = min((f["event_time"] for f in every), key=parse_time)
        inc["last_seen"] = max((f["last_event_time"] for f in every), key=parse_time)
        escalation = self._cross_domain_attack(live)
        computed = "critical" if escalation else top["severity"]
        if _rank(computed) > _rank(inc["computed_severity"]):
            # Only something new raises it, so a severity lowered by an analyst stays lowered.
            inc["computed_severity"] = computed
            inc["severity"] = max(inc["severity"], computed, key=_rank)
            if escalation:
                self._history(incident_id, inc["status"], inc["status"], escalation)
        elif inc["severity"] == "critical" and _rank(computed) < RANK["critical"]:
            note = (
                "stays critical although the findings that made it so no longer match"
            )
            if self.cross and not self._noted(incident_id, note):
                self._history(incident_id, inc["status"], inc["status"], note)
        changed = [k for k in inc if inc[k] != before[k]]
        if changed:
            self._update_incident(inc, *changed)

    def _cross_domain_attack(self, live: list[dict]) -> str | None:
        for c in live:
            if c["domain"] != "cloud" or self.members[c["finding_id"]]["level"] is None:
                continue
            for a in live:
                if _attack(a, c):
                    return (
                        f"critical: {a['detector_id']} and {c['detector_id']} in session "
                        f"{c['sessions'][0]}"
                    )
        return None

    def _noted(self, incident_id: str, note: str) -> bool:
        return bool(
            self._all(
                f"SELECT 1 AS x FROM {self.history_table} WHERE incident_id=? AND reason=?",  # nosec B608
                (incident_id, note),
            )
        )

    def _set_status(self, inc: dict, status: str, reason: str) -> None:
        old, inc["status"] = inc["status"], status
        self._update_incident(inc, "status")
        self._history(inc["incident_id"], old, status, reason)

    # -- alerts -----------------------------------------------------------------------

    def _alert(self) -> None:
        for inc in self._active():
            if _rank(inc["severity"]) <= _rank(inc["alerted_severity"]):
                continue
            self.stats["escalated"] += 1
            if self.alert_config is None:
                continue
            incident_id, live = inc["incident_id"], self._in(inc["incident_id"])
            top = max((_rank(f["severity"]) for f in live), default=0)
            confidence = min(
                (f["confidence"] for f in live if _rank(f["severity"]) == top),
                key=lambda value: {"low": 0, "medium": 1, "high": 2}.get(value, -1),
                default="unknown",
            )
            brief = alert_brief(
                {**inc, "confidence": confidence},
                sorted({f["detector_id"] for f in live}),
            )
            if incident_id in self.moved_from:
                brief["Executive Summary"] += (
                    f". Includes a finding moved from {self.moved_from[incident_id]}"
                )
            if not should_alert(brief["Severity"], self.alert_config):
                continue  # stays unalerted, and may escalate later
            reopened = self._all(
                f"SELECT MAX(id) AS id FROM {self.history_table} "  # nosec B608
                f"WHERE incident_id=? AND new_status='open' AND old_status IN ({','.join('?' * len(CLOSED))})",
                (incident_id, *CLOSED),
            )[0]["id"]
            generation = f"-{reopened}" if reopened is not None else ""
            key = f"{incident_id}{generation}-{inc['severity']}"
            if self.shadow:
                self.stats["alerts"] += self.conn.execute(
                    "INSERT INTO shadow_alert_keys VALUES(?,?) ON CONFLICT DO NOTHING",
                    (key, self.stamp),
                ).rowcount
            else:
                self.stats["alerts"] += enqueue_alert(
                    key, brief, cfg=self.alert_config, conn=self.conn
                )
            inc["alerted_severity"] = inc["severity"]
            self._update_incident(inc, "alerted_severity")

    # -- writing ---------------------------------------------------------------------

    def _update_incident(self, inc: dict, *fields: str) -> None:
        self.conn.execute(
            f"UPDATE {self.incidents_table} SET {','.join(f'{k}=?' for k in fields)} "  # nosec B608
            "WHERE incident_id=?",
            (*(inc[k] for k in fields), inc["incident_id"]),
        )

    def _update_member(self, member: dict, **values: Any) -> None:
        changed = {k: v for k, v in values.items() if member[k] != v}
        if changed:
            member.update(changed)
            self.conn.execute(
                f"UPDATE {self.members_table} SET {','.join(f'{k}=?' for k in changed)} "  # nosec B608
                "WHERE finding_id=?",
                (*changed.values(), member["finding_id"]),
            )

    def _history(self, incident_id, old, new, reason) -> None:
        add_history(
            self.conn,
            self.history_table,
            incident_id,
            old,
            new,
            self.actor,
            reason,
            self.stamp,
        )


def add_history(conn, table, incident_id, old, new, actor, reason, at) -> None:
    columns, marks = (
        "incident_id,old_status,new_status,actor,reason,changed_at",
        "?,?,?,?,?,?",
    )
    if table.startswith("shadow_"):  # numbered like production's, so alert keys compare
        columns = f"id,{columns}"
        marks = f"(SELECT COALESCE(MAX(id),0)+1 FROM {table}),{marks}"  # nosec B608
    conn.execute(
        f"INSERT INTO {table}({columns}) VALUES({marks})",  # nosec B608
        (incident_id, old, new, str(actor)[:128], str(reason)[:1000], at),
    )


def utc_now() -> datetime:
    return datetime.now(timezone.utc)
