"""Join agent and cloud findings into incidents.

    python -m correlation.run

Until ``python -m correlation.owner correlation`` hands incidents over, this is a rehearsal: it
writes only the shadow_* tables, including the alerts it would have sent (shadow_alert_keys).
It never writes findings or their attribution.
"""

from __future__ import annotations

import argparse
from contextlib import closing
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any

from correlation.engine import Engine, add_history, utc_now
from correlation.owner import lock_incidents, owner_of
from detection.incidents import COMPONENTS
from reporting.db import connect

SHADOWED = ("incidents", "incident_findings", "incident_history", "incident_links")
_COLUMNS = {
    "incidents": "incident_id,entity_id,status,severity,title,opened_at,first_seen,last_seen,"
    "alerted_severity,computed_severity",
    "incident_findings": "finding_id,incident_id,level,rationale,matched_finding_id,host_session,"
    "binding_version,move_count,deferred_entity_id,deferred_reason,deferred_at",
    "incident_history": "id,incident_id,old_status,new_status,actor,reason,changed_at",
    "incident_links": "from_id,to_id,kind,finding_id,reason,actor,created_at",
}


def correlate_as(
    caller: str,
    db=None,
    *,
    window_minutes: int,
    alerts: bool = True,
    now: datetime | None = None,
) -> dict[str, Any]:
    """One correlation by ``detection`` or ``correlation``, in one transaction.

    Only the owner changes incidents or queues alerts. When detection owns them, correlation
    runs in the shadow tables; when correlation does, detection does nothing here.
    """
    from reporting.alert_outbox import dispatch_pending
    from reporting.notifications import _load_alert_config

    now = now or utc_now()
    with closing(connect(db)) as conn:
        with conn:
            lock_incidents(conn)
            owner = owner_of(conn)
            if caller == "detection" and owner != caller:
                return {"mode": "skipped", "escalated": 0, "alerts": 0}
            shadow = owner != caller
            unseen = _follow_production(conn) if shadow else []
            stats = Engine(
                conn,
                cross=caller == "correlation",
                shadow=shadow,
                window=timedelta(minutes=window_minutes),
                now=now,
                alert_config=_load_alert_config() if alerts else None,
            ).run()
            _repeat_triage(conn, unseen)
            mode = "shadow" if shadow else caller
            conn.execute(
                "INSERT INTO correlation_runs(started_at,mode,input_sha256,findings) "
                "VALUES(?,?,?,?)",
                (now.isoformat(), mode, stats["input_sha256"], stats["findings"]),
            )
    if alerts and not shadow:
        dispatch_pending(db_path=db)  # outside the transaction: it calls the webhook
    return {**stats, "mode": mode}


def _follow_production(conn) -> list[tuple]:
    """Start from production's incidents, then repeat what people did to them since.

    Returns the triage of incidents that no rehearsal has seen yet. This run creates them, so
    their triage is repeated after it.
    """
    unseen: list[tuple] = []
    ((synced,),) = conn.execute(
        "SELECT synced_history FROM shadow_state WHERE id=1"
    ).fetchall()
    ((latest,),) = conn.execute(
        "SELECT COALESCE(MAX(id),0) FROM incident_history"
    ).fetchall()
    if synced is None:
        conn.execute("DELETE FROM shadow_alert_keys")
        for table in SHADOWED:
            columns = _COLUMNS[table]
            conn.execute(f"DELETE FROM shadow_{table}")  # nosec B608
            conn.execute(
                f"INSERT INTO shadow_{table}({columns}) SELECT {columns} FROM {table}"  # nosec B608
            )
    else:
        marks = ",".join("?" * len(COMPONENTS))
        triage = conn.execute(
            "SELECT incident_id,old_status,new_status,actor,reason,changed_at "
            f"FROM incident_history WHERE id>? AND actor NOT IN ({marks}) ORDER BY id",  # nosec B608
            (synced, *COMPONENTS),
        ).fetchall()
        unseen = _repeat_triage(conn, triage)
    conn.execute("UPDATE shadow_state SET synced_history=? WHERE id=1", (latest,))
    return unseen


def _repeat_triage(conn, triage: list[tuple]) -> list[tuple]:
    """Do to the shadow incidents what people did to production's. Returns the rows about
    incidents the shadow tables don't hold.

    shortcut: when the rehearsal grouped a finding elsewhere, production's incident never exists
    there and its triage is dropped; people have to compare those by hand anyway.
    """
    seen = {r[0] for r in conn.execute("SELECT incident_id FROM shadow_incidents")}
    for incident_id, old, new, actor, reason, at in triage:
        if incident_id not in seen:
            continue
        if old == new:  # an analyst changed the severity
            conn.execute(
                "UPDATE shadow_incidents SET severity=(SELECT severity FROM incidents i "
                "WHERE i.incident_id=shadow_incidents.incident_id) WHERE incident_id=?",
                (incident_id,),
            )
        else:
            conn.execute(
                "UPDATE shadow_incidents SET status=?,alerted_severity=CASE WHEN ?='open' "
                "THEN NULL ELSE alerted_severity END WHERE incident_id=?",
                (new, new, incident_id),
            )
        add_history(
            conn, "shadow_incident_history", incident_id, old, new, actor, reason, at
        )
    return [row for row in triage if row[0] not in seen]


def window_minutes(path: Path | None = None) -> int:
    from detection.run import THRESHOLDS_PATH, load_thresholds

    thresholds = load_thresholds(path or THRESHOLDS_PATH)
    return int((thresholds.get("incidents") or {}).get("window_minutes", 60))


def run_correlation(db=None, *, alerts: bool = True, now=None) -> dict[str, Any]:
    return correlate_as(
        "correlation", db, window_minutes=window_minutes(), alerts=alerts, now=now
    )


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Join agent and cloud findings into incidents"
    )
    p.add_argument("--db", default=None)
    args = p.parse_args(argv)
    try:
        s = run_correlation(args.db)
    except (ValueError, OSError) as exc:
        print(f"[CORRELATE] failed: {exc}")
        return 1
    shadow = " (rehearsal, nothing sent)" if s["mode"] == "shadow" else ""
    print(
        f"[CORRELATE]{shadow} {s['findings']} finding(s), {s['moved']} moved, "
        f"{s['deferred']} move(s) deferred, {s['alerts']} alert(s)"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
