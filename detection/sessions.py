"""Which agent owns a host session (``H``), proven by an event signed with that agent's own key.

Each row keeps the exact log line that proved it and the chain links on both sides, so it can be
checked again after the log file has been pruned.
"""

from __future__ import annotations

import json
from datetime import timezone
from pathlib import Path

from detection.blueprints import parse_time
from ingestion.agent_events import _chain_link, is_host_session
from ingestion.log_keys import LogKey


def add_claim(
    claims: dict,
    event: dict,
    entry: LogKey | None,
    proof: tuple[str, str, str, int],
) -> None:
    """Note that this event ties its host session to its agent, if its key can prove it.

    ``proof``: the log line, the links before and after it, and its line number.
    """
    host = event["execution"].get("host_session")
    if (
        entry is None
        or entry.agent_id != event["actor"]["id"]
        or event["source"]["type"] != "mcp_proxy"
        or not host
        or not is_host_session(host)
    ):
        return
    at = parse_time(event["event_time"]).astimezone(timezone.utc)
    time = at.isoformat(timespec="microseconds")
    claim = claims.setdefault(
        (entry.agent_id, host),
        {"first": time, "last": time, "key_id": entry.key_id, "proof": proof},
    )
    claim["first"], claim["last"] = min(claim["first"], time), max(claim["last"], time)


def save_claims(conn, claims: dict) -> None:
    # The first proof is kept. Times widen, compared as text: all are UTC in one format.
    conn.executemany(
        "INSERT INTO agent_sessions(agent_id,host_session,first_seen,last_seen,key_id,log_file,"
        "line_number,line,previous_link,link) VALUES(?,?,?,?,?,?,?,?,?,?) "
        "ON CONFLICT(agent_id,host_session) DO UPDATE SET "
        "first_seen=CASE WHEN excluded.first_seen<agent_sessions.first_seen "
        "THEN excluded.first_seen ELSE agent_sessions.first_seen END,"
        "last_seen=CASE WHEN excluded.last_seen>agent_sessions.last_seen "
        "THEN excluded.last_seen ELSE agent_sessions.last_seen END",
        [
            (
                agent,
                host,
                c["first"],
                c["last"],
                c["key_id"],
                c["log_file"],
                c["proof"][3],
                c["proof"][0],
                c["proof"][1],
                c["proof"][2],
            )
            for (agent, host), c in claims.items()
        ],
    )


def drop_unproven(
    conn, registry: dict[str, LogKey], secrets: dict[str, str]
) -> list[str]:
    """Remove sessions whose proof no longer holds: another key, or past a retired key's boundary.

    Returns the keys whose secret is missing; their sessions can't be checked and are kept.
    """
    missing = set()
    for agent, host, key_id, log_file, number, line, before, after in conn.execute(
        "SELECT agent_id,host_session,key_id,log_file,line_number,line,previous_link,link "
        "FROM agent_sessions"
    ).fetchall():
        entry = registry.get(key_id)
        if entry and entry.agent_id == agent and not secrets.get(key_id):
            missing.add(key_id)
            continue
        if entry is None or not _proven(
            entry,
            secrets.get(key_id, ""),
            agent,
            host,
            log_file,
            number,
            line,
            before,
            after,
        ):
            conn.execute(
                "DELETE FROM agent_sessions WHERE agent_id=? AND host_session=?",
                (agent, host),
            )
    return sorted(missing)


def _proven(entry, secret, agent, host, log_file, number, line, before, after) -> bool:
    if entry.status == "retired":
        last_trusted, _ = entry.files.get(Path(json.loads(log_file)[1]).name, (0, ""))
        if number > last_trusted:
            return False
    if (
        entry.agent_id != agent
        or _chain_link(before, line.encode("utf-8"), secret) != after
    ):
        return False
    event = json.loads(line)
    return (
        event["actor"]["id"] == agent and event["execution"].get("host_session") == host
    )


def conflicts(conn, claims: dict) -> list[str]:
    """Host sessions in ``claims`` that more than one agent claims. None of them can be trusted."""
    problems = []
    for host in sorted({host for _, host in claims}):
        agents = [
            row[0]
            for row in conn.execute(
                "SELECT agent_id FROM agent_sessions WHERE host_session=? ORDER BY agent_id",
                (host,),
            )
        ]
        if len(agents) > 1:
            problems.append(
                f"host session {host} is claimed by {' and '.join(agents)}; "
                "it is attributed to neither"
            )
    return problems
