"""Who groups findings into incidents: ``detection`` (agent findings only) or ``correlation``.

    python -m correlation.owner                # show it
    python -m correlation.owner correlation    # hand over, or back with: detection

The setting is in the database, because two hosts could disagree about an environment variable.
Whoever correlates reads it under the incident mutex, so a switch waits for a run in progress.
"""

from __future__ import annotations

import argparse
from contextlib import closing

from reporting.db import connect

OWNERS = ("detection", "correlation")


def lock_incidents(conn) -> None:
    """Everything that changes an incident holds this until it commits."""
    conn.execute("UPDATE agent_incident_mutex SET id=1 WHERE id=1")


def owner_of(conn) -> str:
    return conn.execute("SELECT owner FROM incident_owner WHERE id=1").fetchone()[0]


def set_owner(owner: str, db=None) -> str:
    """Returns the previous owner. The next shadow run starts from production's incidents."""
    if owner not in OWNERS:
        raise ValueError(f"owner must be {' or '.join(OWNERS)}")
    with closing(connect(db)) as conn, conn:
        lock_incidents(conn)
        previous = owner_of(conn)
        conn.execute("UPDATE incident_owner SET owner=? WHERE id=1", (owner,))
        if owner != previous:
            conn.execute("UPDATE shadow_state SET synced_history=NULL WHERE id=1")
    return previous


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(description="Show or change who groups findings")
    p.add_argument("owner", nargs="?", choices=OWNERS)
    p.add_argument("--db", default=None)
    args = p.parse_args(argv)
    if args.owner:
        print(f"[OWNER] {set_owner(args.owner, args.db)} -> {args.owner}")
        return 0
    with closing(connect(args.db)) as conn:
        print(f"[OWNER] {owner_of(conn)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
