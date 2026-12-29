"""Attribute AWS activity to agents and look for risky cloud changes.

    python -m cloud_detection.run

Reads events the pipeline stored (ingestion/cloud_evidence.py). Each run first files new events
under their AWS session, then judges every session whose events, agent mapping or role bindings
changed. A session is judged from all of its events, in one transaction, so an interrupted or
repeated run ends in the same state. This is the only writer of attribution and retractions.
"""

from __future__ import annotations

import argparse
import hashlib
import json
from collections import defaultdict
from collections.abc import Collection
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import yaml

from cloud_detection.bindings import NO_KEY, Binding, Bindings
from cloud_detection.rules import RULES, VERSION, Hit, evaluate
from detection.blueprints import BLUEPRINT_DIR, load_blueprints, parse_time
from detection.detectors import MAX_EVIDENCE
from detection.store import AGENT_INDEX_MARK
from ingestion.log_keys import load_log_keys
from reporting.db import connect, rows_as_dicts

SETTINGS_PATH = Path(__file__).resolve().parents[1] / "config" / "cloud_detection.yaml"
ACTOR = "cloud_detection"
_BATCH = 5000

_REASONS = {
    "missing_source_identity": (
        "high",
        "Agent role used without a session identity",
        "The role belongs to one agent, but the session names no agent launch",
    ),
    "role_not_bound": (
        "high",
        "Agent used an AWS role it is not approved for",
        "The session belongs to this agent, and no blueprint allowed it to use the role then",
    ),
    "session_name_mismatch": (
        "high",
        "AWS session name differs from the agent's session",
        "The role session name is not the agent's host session ID",
    ),
    "unmapped_at_expiry": (
        "medium",
        "Agent role used by an unknown session",
        "The role belongs to one agent, but no agent ever reported this session",
    ),
}


def load_settings(path: Path = SETTINGS_PATH) -> dict[str, float]:
    data = yaml.safe_load(path.read_text(encoding="utf-8"))
    expected = {
        "pending_deadline_hours",
        "delivery_delay_seconds",
        "high_resource_count",
    }
    if not isinstance(data, dict) or set(data) != expected:
        raise ValueError(f"{path.name}: needs exactly {', '.join(sorted(expected))}")
    for key, value in data.items():
        if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
            raise ValueError(f"{path.name}: {key} must be a number above 0")
    return data


@dataclass(frozen=True)
class Judgement:
    """Who one event is attributed to, and whether they were allowed to (contracts, section 2)."""

    state: str
    agent_id: str | None = None
    reason: str = ""  # of the CLD-004 it calls for
    version: str | None = None


def judge(
    mapping: str,
    agent: str | None,
    host: str,
    session_name: str,
    bindings: list[Binding],
) -> Judgement:
    """``bindings``: those of the event's role that held at the event's time."""
    exclusive = next((b for b in bindings if b.exclusive), None)
    if mapping == "mapped":
        own = next((b for b in bindings if b.agent_id == agent), None)
        if own is None:
            return Judgement("boundary_violation", agent, "role_not_bound")
        if own.role_use == "initial" and session_name != host:
            return Judgement(
                "boundary_violation", agent, "session_name_mismatch", own.version
            )
        return Judgement("resolved", agent, "", own.version)
    if mapping == "none" and exclusive:
        return Judgement(
            "boundary_violation",
            exclusive.agent_id,
            "missing_source_identity",
            exclusive.version,
        )
    if mapping == "pending":
        return Judgement("pending")
    if mapping == "unmapped" and exclusive and exclusive.has_key:
        return Judgement("unresolved", None, "unmapped_at_expiry", exclusive.version)
    return Judgement("unresolved")


def _finding_id(*parts: str) -> str:
    return hashlib.sha256("|".join(parts).encode()).hexdigest()[:24]


class _Run:
    def __init__(self, conn, bindings: Bindings, settings: dict, now: datetime):
        self.conn, self.bindings, self.settings = conn, bindings, settings
        self.now, self.stamp = now, now.isoformat()
        self.stats: dict[str, Any] = {
            "events_new": 0,
            "unidentified": 0,
            "slow_deliveries": 0,
            "sessions_judged": 0,
            "findings_new": 0,
            "retracted": 0,
        }

    def lock(self) -> None:
        # Shared with agent indexing, so a session mapping can't change under a judgement.
        self.conn.execute("UPDATE agent_detection_mutex SET id=1 WHERE id=1")

    # -- new events ---------------------------------------------------------------------

    def file_new_events(self) -> bool:
        """File one batch under its sessions and mark it done. False when none are left."""
        with self.conn:
            self.lock()
            rows = self.conn.execute(
                "SELECT recipient_account_id,event_id,issuer_arn,session_instance,event_time,"
                "indexed_at,payload FROM cloud_verified_events WHERE analysed_at IS NULL "
                "ORDER BY event_time,event_id LIMIT ?",
                (_BATCH,),
            ).fetchall()
            sessions: dict[tuple, list] = defaultdict(list)
            role_days = set()
            for account, event_id, issuer, instance, at, indexed, payload in rows:
                event = json.loads(payload)
                self._count_delay(event)
                if instance:
                    sessions[(account, issuer, instance)].append((at, indexed, event))
                    continue
                bound = self.bindings.at(issuer, parse_time(at)) if issuer else []
                self._rule_findings(event, Judgement("unresolved"), bool(bound), "")
                if issuer:
                    self.stats["unidentified"] += 1
                    if not event["principal"]["source_identity"] and any(
                        b.exclusive for b in bound
                    ):
                        role_days.add((account, issuer, at[:10]))
            for key, events in sessions.items():
                self._file_session(key, events)
            self.conn.executemany(
                "UPDATE cloud_verified_events SET analysed_at=? "
                "WHERE recipient_account_id=? AND event_id=?",
                [(self.stamp, r[0], r[1]) for r in rows],
            )
            for key in sorted(role_days):
                self._unidentified_on_exclusive_role(*key)
        self.stats["events_new"] += len(rows)
        return len(rows) == _BATCH

    def _count_delay(self, event: dict) -> None:
        delivered = event["provenance"].get("delivered_at")
        if delivered:
            delay = parse_time(delivered) - parse_time(event["event_time_utc"])
            limit = self.settings["delivery_delay_seconds"]
            self.stats["slow_deliveries"] += delay.total_seconds() > limit

    def _file_session(self, key: tuple, events: list) -> None:
        principal = events[0][2]["principal"]
        host = principal["source_identity"]
        deadline = self._deadline(parse_time(min(indexed for _, indexed, _ in events)))
        times = [at for at, _, _ in events]
        # judged='' asks for a new judgement, even if the run is killed before it gets there.
        self.conn.execute(
            "INSERT INTO cloud_sessions(recipient_account_id,issuer_arn,session_instance,"
            "source_identity,session_name,first_event_time,last_event_time,deadline,"
            "mapping_state,agent_id,judged) VALUES(?,?,?,?,?,?,?,?,?,NULL,'') "
            "ON CONFLICT(recipient_account_id,issuer_arn,session_instance) DO UPDATE SET judged='',"
            "first_event_time=CASE WHEN excluded.first_event_time<cloud_sessions.first_event_time "
            "THEN excluded.first_event_time ELSE cloud_sessions.first_event_time END,"
            "last_event_time=CASE WHEN excluded.last_event_time>cloud_sessions.last_event_time "
            "THEN excluded.last_event_time ELSE cloud_sessions.last_event_time END",
            (
                *key,
                host,
                principal["session_name"],
                min(times),
                max(times),
                deadline,
                "pending" if host else "none",
            ),
        )

    def _deadline(self, start: datetime) -> str:
        hours = self.settings["pending_deadline_hours"]
        return (start + timedelta(hours=hours)).isoformat()

    def _unidentified_on_exclusive_role(
        self, account: str, role: str, day: str
    ) -> None:
        """One finding per role and day, however many events have no usable session.

        shortcut: judged when the events arrive, and not again if a binding changes later; judge
        these days again if roles are often bound after they were used.
        """
        events, binding = [], None
        for (payload,) in self.conn.execute(
            "SELECT payload FROM cloud_verified_events WHERE recipient_account_id=? AND "
            "issuer_arn=? AND session_instance='' AND source_identity='' AND event_time>=? "
            "AND event_time<? ORDER BY event_time,event_id",
            (
                account,
                role,
                day,
                day + "U",
            ),  # "U" sorts right after the "T" in a timestamp
        ).fetchall():
            event = json.loads(payload)
            holding = self.bindings.at(role, parse_time(event["event_time_utc"]))
            exclusive = next((b for b in holding if b.exclusive), None)
            if exclusive:
                binding = exclusive
                events.append(event)
        if binding:
            verdict = judge("none", None, "", "", [binding])
            self._violation((account, role, ""), day, verdict, events, "")

    # -- sessions -----------------------------------------------------------------------

    def judge_sessions(self, horizon: str) -> None:
        claims = self._claims()
        indexed = self._agent_index_time()
        # shortcut: reads every session inside the retention period; add an index on the
        # columns below when that takes long.
        for account, role, instance, host, state, deadline, judged in self.conn.execute(
            "SELECT recipient_account_id,issuer_arn,session_instance,source_identity,"
            "mapping_state,deadline,judged FROM cloud_sessions "
            "WHERE judged='' OR last_event_time>=? "
            "ORDER BY first_event_time,recipient_account_id,issuer_arn,session_instance",
            (horizon,),
        ).fetchall():
            due = state == "pending" and self._expired(deadline, indexed)
            if due or judged != self._basis(claims.get(host, []), role):
                self._judge_session((account, role, instance))

    def _claims(self, host: str | None = None) -> dict[str, list[str]]:
        where, args = (
            (" WHERE host_session=?", (host,)) if host is not None else ("", ())
        )
        claims: dict[str, list[str]] = defaultdict(list)
        for h, agent in self.conn.execute(
            f"SELECT host_session,agent_id FROM agent_sessions{where} ORDER BY agent_id",  # nosec B608
            args,
        ).fetchall():
            claims[h].append(agent)
        return claims

    def _agent_index_time(self) -> str:
        row = self.conn.execute(
            "SELECT last_event_time FROM watermark WHERE source=?", (AGENT_INDEX_MARK,)
        ).fetchone()
        return row[0] if row else ""

    def _expired(self, deadline: str, indexed: str) -> bool:
        """Past the deadline, and agent logs were read successfully since: a stalled indexer
        must not make sessions look unknown."""
        return bool(indexed) and parse_time(deadline) <= min(
            self.now, parse_time(indexed)
        )

    def _basis(self, agents: list[str], role: str) -> str:
        """What a judgement rests on besides the events. When it changes, judge again."""
        text = json.dumps([agents, self.bindings.describe(role)])
        return hashlib.sha256(text.encode()).hexdigest()

    def _judge_session(self, key: tuple[str, str, str]) -> None:
        where = "recipient_account_id=? AND issuer_arn=? AND session_instance=?"
        with self.conn:
            self.lock()
            host, name, state, agent, deadline = self.conn.execute(
                "SELECT source_identity,session_name,mapping_state,agent_id,deadline "
                f"FROM cloud_sessions WHERE {where}",  # nosec B608
                key,
            ).fetchone()
            agents = self._claims(host)[host] if host else []
            if not host:
                new_state = "none"
            elif len(agents) > 1:
                new_state = "ambiguous"
            elif agents:
                new_state = "mapped"
            elif state in ("mapped", "ambiguous"):  # the mapping was withdrawn
                new_state, deadline = "pending", self._deadline(self.now)
            elif state == "pending" and self._expired(
                deadline, self._agent_index_time()
            ):
                new_state = "unmapped"
            else:
                new_state = state
            agent = agents[0] if new_state == "mapped" else None

            filed = {
                r[0]
                for r in self.conn.execute(
                    f"SELECT finding_id FROM findings WHERE {where} "  # nosec B608
                    "AND detector_id<>'CLD-004'",
                    key,
                ).fetchall()
            }
            violations: dict[tuple[str, str], tuple[Judgement, list]] = {}
            for (payload,) in self.conn.execute(
                f"SELECT payload FROM cloud_verified_events WHERE {where} "  # nosec B608
                "ORDER BY event_time,event_id",
                key,
            ).fetchall():
                event = json.loads(payload)
                holding = self.bindings.at(key[1], parse_time(event["event_time_utc"]))
                verdict = judge(new_state, agent, host, name, holding)
                self._rule_findings(
                    event,
                    verdict,
                    bool(holding) or agent is not None,
                    host if agent else "",
                    new_state,
                    filed,
                )
                if verdict.reason:
                    group = (event["event_time_utc"][:10], verdict.reason)
                    violations.setdefault(group, (verdict, []))[1].append(event)
            standing = {}
            for (day, _), (verdict, events) in violations.items():
                standing[
                    self._violation(key, day, verdict, events, host if agent else "")
                ] = (day, verdict.reason)
            self._retract_others(key, standing, new_state)
            self.conn.execute(
                f"UPDATE cloud_sessions SET mapping_state=?,agent_id=?,deadline=?,judged=? WHERE {where}",  # nosec B608
                (new_state, agent, deadline, self._basis(agents, key[1]), *key),
            )
        self.stats["sessions_judged"] += 1

    # -- findings -----------------------------------------------------------------------

    def _rule_findings(
        self,
        event: dict,
        verdict: Judgement,
        by_agent: bool,
        host: str,
        mapping: str = "none",
        filed: Collection[str] = (),
    ) -> None:
        """``filed``: findings that exist already. Their attribution follows the session even when
        a changed binding means that the rule would not fire today."""
        limit = int(self.settings["high_resource_count"])
        account = event["recipient_account_id"]
        hits = {h.detector_id: h for h in evaluate(event, by_agent, limit)}
        for detector in RULES:
            finding_id = _finding_id(detector, account, event["event_id"])
            if detector not in hits and finding_id not in filed:
                continue
            hit = hits.get(detector) or Hit(detector, "", "", "")
            self._write(
                finding_id,
                hit.detector_id,
                hit.title,
                hit.reason,
                hit.severity,
                (
                    account,
                    event["principal"]["issuer_arn"],
                    event["principal"]["session_instance"],
                ),
                verdict,
                [event],
                host,
                f"session is {mapping}",
            )

    def _violation(
        self, key: tuple, day: str, verdict: Judgement, events: list, host: str
    ) -> str:
        """CLD-004: one per session, reason and UTC day."""
        severity, title, reason = _REASONS[verdict.reason]
        finding_id = _finding_id("CLD-004", *key, verdict.reason, day)
        self._write(
            finding_id,
            "CLD-004",
            title,
            f"{reason}: {key[1]}",
            severity,
            key,
            verdict,
            events,
            host,
            verdict.reason,
        )
        return finding_id

    def _write(
        self,
        finding_id,
        detector,
        title,
        reason,
        severity,
        key,
        verdict,
        events,
        host,
        why,
    ) -> None:
        """Insert the finding, or bring it up to date with one history row per changed field."""
        principal = events[0]["principal"]["entity_id"]
        entity = f"agent:{verdict.agent_id}" if verdict.agent_id else principal
        attributes = {
            "host_sessions": [host] if host else [],
            "session_name": events[0]["principal"]["session_name"],
            "actions": sorted({e["action"] for e in events})[:20],
            "event_count": len(events),
        }
        refs = [
            {"account": e["recipient_account_id"], "event_id": e["event_id"]}
            for e in events[:MAX_EVIDENCE]
        ]
        judged = {
            "entity_id": entity,
            "attribution_state": verdict.state,
            "attribution_reason": verdict.reason,
            "blueprint_version": verdict.version,
        }
        old = rows_as_dicts(
            self.conn.execute(
                "SELECT * FROM findings WHERE finding_id=?", (finding_id,)
            )
        )
        if not old:
            source = events[0]["provenance"]
            self.conn.execute(
                "INSERT INTO findings(finding_id,domain,detector_id,detector_version,title,"
                "reason,severity,confidence,principal_entity_id,event_time,last_event_time,"
                "detected_at,attributes,evidence_refs,provenance,recipient_account_id,issuer_arn,"
                "session_instance,entity_id,attribution_state,attribution_reason,"
                "blueprint_version) VALUES(?,'cloud',?,?,?,?,?,'high',?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (
                    finding_id,
                    detector,
                    VERSION,
                    title,
                    reason,
                    severity,
                    principal,
                    events[0]["event_time_utc"],
                    events[-1]["event_time_utc"],
                    self.stamp,
                    json.dumps(attributes),
                    json.dumps(refs),
                    json.dumps(
                        {
                            "source_class": events[0]["source_class"],
                            "log_group": source.get("log_group"),
                        }
                    ),
                    *key,
                    *judged.values(),
                ),
            )
            self.stats["findings_new"] += 1
            return
        row = old[0]
        for field, value in judged.items():
            if row[field] != value:
                self._history(finding_id, field, row[field], value, why)
        restored = row["retracted_at"] is not None
        if restored:
            self._history(finding_id, "retracted_at", row["retracted_at"], None, why)
        seen_again = json.loads(row["attributes"])["event_count"] < len(events)
        update = {
            **judged,
            "attributes": json.dumps(attributes),
            "evidence_refs": json.dumps(refs),
            "event_time": events[0]["event_time_utc"],
            "last_event_time": events[-1]["event_time_utc"],
            "retracted_at": None,
            "retraction_reason": None,
            # A new detection reopens a resolved incident; a new attribution alone doesn't.
            "detected_at": self.stamp if restored or seen_again else row["detected_at"],
        }
        if any(row[k] != v for k, v in update.items()):
            fields = ",".join(f"{k}=?" for k in update)
            self.conn.execute(
                f"UPDATE findings SET {fields} WHERE finding_id=?",  # nosec B608
                (*update.values(), finding_id),
            )

    def _retract_others(self, key: tuple, standing: dict, state: str) -> None:
        """Withdraw this session's CLD-004s that no longer hold. Their rows stay."""
        for finding_id, at, refs in self.conn.execute(
            "SELECT finding_id,event_time,evidence_refs FROM findings WHERE detector_id='CLD-004' "
            "AND recipient_account_id=? AND issuer_arn=? AND session_instance=? "
            "AND retracted_at IS NULL ORDER BY finding_id",
            key,
        ).fetchall():
            if finding_id in standing or not self._still_indexed(json.loads(refs)):
                continue
            replacement = next(
                (f"{i} ({r})" for i, (day, r) in standing.items() if day == at[:10]),
                None,
            )
            reason = (
                f"replaced by {replacement}" if replacement else f"session is {state}"
            )
            self.conn.execute(
                "UPDATE findings SET retracted_at=?,retraction_reason=? WHERE finding_id=?",
                (self.stamp, reason, finding_id),
            )
            self._history(finding_id, "retracted_at", None, self.stamp, reason)
            self.stats["retracted"] += 1

    def _still_indexed(self, refs: list[dict]) -> bool:
        """Retention may have removed the events; that is no reason to withdraw a finding."""
        return any(
            self.conn.execute(
                "SELECT 1 FROM cloud_verified_events WHERE recipient_account_id=? AND event_id=?",
                (r["account"], r["event_id"]),
            ).fetchone()
            for r in refs
        )

    def _history(self, finding_id, field, old, new, reason) -> None:
        self.conn.execute(
            "INSERT INTO finding_history(finding_id,field,old_value,new_value,actor,reason,"
            "changed_at) VALUES(?,?,?,?,?,?,?)",
            (finding_id, field, old, new, ACTOR, reason, self.stamp),
        )

    def session_metrics(self) -> dict[str, Any]:
        counts = dict(
            self.conn.execute(
                "SELECT mapping_state,COUNT(*) FROM cloud_sessions GROUP BY mapping_state"
            ).fetchall()
        )
        oldest = self.conn.execute(
            "SELECT MIN(deadline) FROM cloud_sessions WHERE mapping_state='pending'"
        ).fetchone()[0]
        waited = None
        if oldest:
            started = parse_time(oldest) - timedelta(
                hours=self.settings["pending_deadline_hours"]
            )
            waited = round((self.now - started).total_seconds() / 3600, 1)
        return {
            "pending_sessions": counts.get("pending", 0),
            "oldest_pending_hours": waited,
            "ambiguous_sessions": counts.get("ambiguous", 0),
        }


def run_cloud_detection(
    db=None, *, blueprint_dir=BLUEPRINT_DIR, now: datetime | None = None
) -> dict[str, Any]:
    from scripts.prune import history_days

    now = now or datetime.now(timezone.utc)
    settings = load_settings()
    keys = load_log_keys()
    bindings = Bindings(load_blueprints(blueprint_dir), keys)
    conn = connect(db)
    try:
        run = _Run(conn, bindings, settings, now)
        while run.file_new_events():
            pass
        run.judge_sessions((now - timedelta(days=history_days())).isoformat())
        return {
            **run.stats,
            **run.session_metrics(),
            "agents_without_key": bindings.without_key(keys, now),
        }
    finally:
        conn.close()


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Attribute and check stored AWS activity")
    p.add_argument("--db", default=None)
    args = p.parse_args(argv)
    try:
        s = run_cloud_detection(args.db)
    except (ValueError, OSError) as exc:
        print(f"[CLOUD] failed: {exc}")
        return 1
    print(
        f"[CLOUD] {s['events_new']} new event(s), {s['sessions_judged']} session(s) judged, "
        f"{s['findings_new']} new finding(s), {s['retracted']} retracted"
    )
    if s["pending_sessions"]:
        print(
            f"[CLOUD] {s['pending_sessions']} session(s) wait for their agent, the oldest for "
            f"{s['oldest_pending_hours']} h"
        )
    if s["ambiguous_sessions"]:
        print(
            f"[CLOUD] {s['ambiguous_sessions']} session(s) are claimed by several agents"
        )
    if s["unidentified"]:
        print(f"[CLOUD] {s['unidentified']} role event(s) had no usable session")
    if s["slow_deliveries"]:
        print(
            f"[CLOUD] {s['slow_deliveries']} event(s) arrived later than delivery_delay_seconds"
        )
    for agent in s["agents_without_key"]:
        print(f"[CLOUD] {agent}: {NO_KEY}")
    return int(bool(s["agents_without_key"]))


if __name__ == "__main__":
    raise SystemExit(main())
