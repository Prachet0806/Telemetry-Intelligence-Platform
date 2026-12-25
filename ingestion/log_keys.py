"""Which agent may sign with which log key, and where a retired key's evidence ends.

    python -m ingestion.log_keys retire KEY_ID REASON [--log data/agent_events] [--db PATH]

``config/log_keys.yaml`` lists the keys; their secrets stay in the environment. Files signed by
an agent's own key live in ``<log>/<key id>/``. Files at the root of the log are signed by a
shared key, so they are used for detection but never to say which agent owns a session.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

REGISTRY_PATH = Path(__file__).resolve().parents[1] / "config" / "log_keys.yaml"
KEY_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
DAY_FILE = re.compile(r"\d{4}-\d{2}-\d{2}\.jsonl")


@dataclass(frozen=True)
class LogKey:
    key_id: str
    agent_id: str | None  # None: a shared key
    status: str  # active | retired | legacy
    files: dict = field(
        default_factory=dict
    )  # retired: name -> (line count, last link)


def _boundary_path(key_id: str) -> Path:
    # Beside the registry and under version control, so a rebuilt or restored database
    # reaches the same answer.
    return REGISTRY_PATH.parent / "log_key_retirements" / f"{key_id}.json"


def _boundary(key_id: str, agent_id: str | None) -> dict[str, tuple[int, str]]:
    path = _boundary_path(key_id)
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError:
        raise ValueError(
            f"log_keys.yaml: {key_id} is retired but {path.name} is missing; "
            "run python -m ingestion.log_keys retire first"
        ) from None
    except ValueError as exc:
        raise ValueError(f"{path.name} is not valid JSON: {exc}") from exc
    if (
        not isinstance(data, dict)
        or data.get("schema_version") != 1
        or data.get("key_id") != key_id
        or data.get("agent_id") != agent_id
        or not isinstance(data.get("files"), list)
    ):
        raise ValueError(f"{path.name} does not match key {key_id} in log_keys.yaml")
    files = {}
    for item in data["files"]:
        name, count, link = (
            (item.get("name"), item.get("line_count"), item.get("last_link"))
            if isinstance(item, dict)
            else (None, None, None)
        )
        if (
            not isinstance(name, str)
            or not DAY_FILE.fullmatch(name)
            or type(count) is not int
            or count < 1
            or not isinstance(link, str)
            or not re.fullmatch(r"[0-9a-f]{64}", link)
            or name in files
        ):
            raise ValueError(f"{path.name}: bad or repeated entry {item!r}")
        files[name] = (count, link)
    return files


def load_log_keys() -> dict[str, LogKey]:
    """The registry; empty when there is none, which makes every key a shared one."""
    if not REGISTRY_PATH.exists():
        return {}
    data = yaml.safe_load(REGISTRY_PATH.read_text(encoding="utf-8")) or {}
    if not isinstance(data, dict) or set(data) - {"schema_version", "keys"}:
        raise ValueError("log_keys.yaml must hold only schema_version and keys")
    if data.get("schema_version") != 1:
        raise ValueError("log_keys.yaml: schema_version must be 1")
    keys = data.get("keys") or {}
    if not isinstance(keys, dict):
        raise ValueError("log_keys.yaml: keys must map key IDs to their settings")
    registry = {}
    for key_id, entry in keys.items():
        if not isinstance(key_id, str) or not KEY_ID.fullmatch(key_id):
            raise ValueError(f"log_keys.yaml: bad key ID {key_id!r}")
        if not isinstance(entry, dict) or set(entry) - {"agent_id", "status"}:
            raise ValueError(f"log_keys.yaml: {key_id} takes only agent_id and status")
        agent, status = entry.get("agent_id"), entry.get("status")
        if status not in ("active", "retired", "legacy"):
            raise ValueError(
                f"log_keys.yaml: {key_id}: status must be active, retired or legacy"
            )
        if agent is not None and (not isinstance(agent, str) or not agent.strip()):
            raise ValueError(f"log_keys.yaml: {key_id}: agent_id must be a name")
        if (status == "active" and not agent) or (status == "legacy" and agent):
            raise ValueError(
                f"log_keys.yaml: {key_id}: an active key needs an agent_id and a legacy key has none"
            )
        files = _boundary(key_id, agent) if status == "retired" else {}
        registry[key_id] = LogKey(key_id, agent, status, files)
    return registry


def retire(key_id: str, reason: str, log: Path, db=None) -> Path:
    """Verify every file the key signed and record where each one ends."""
    from ingestion.agent_events import (
        LogIntegrityError,
        _log_keys,
        log_files,
        signed_by,
        verified_lines,
    )

    entry, secret = load_log_keys().get(key_id), _log_keys().get(key_id)
    if entry is None or entry.status == "retired":
        raise ValueError(f"{key_id} is not a key in use in log_keys.yaml")
    if not secret:
        raise ValueError(f"the secret of {key_id} is needed to verify its files")
    if not reason.strip():
        raise ValueError("a reason is required")
    out = _boundary_path(key_id)
    if out.exists():
        raise ValueError(f"{out.name} already exists")
    folder = log / key_id if entry.agent_id else log
    files = _pruned_files(folder, db) if entry.agent_id else {}
    for file in log_files(folder):
        if file.parent != folder or not signed_by(file, secret):
            if entry.agent_id and file.stat().st_size:
                raise LogIntegrityError(f"{file.name} was not signed with {key_id}")
            continue
        count, link = 0, ""
        for count, _, link in verified_lines(file, keys={key_id: secret}):
            pass
        files[file.name] = (count, link)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "key_id": key_id,
                "agent_id": entry.agent_id,
                "retired_at": datetime.now(timezone.utc).isoformat(),
                "reason": reason,
                "files": [
                    {"name": name, "line_count": count, "last_link": link}
                    for name, (count, link) in sorted(files.items())
                ],
            },
            indent=2,
        )
        + "\n",
        encoding="utf-8",
    )
    return out


def _pruned_files(folder: Path, db) -> dict[str, tuple[int, str]]:
    """Files retention already removed. Sessions proven by them must stay inside the boundary."""
    from reporting.db import connect_readonly

    conn = connect_readonly(db)
    if conn is None:
        return {}
    try:
        rows = conn.execute(
            "SELECT file_key,line_count,last_link FROM log_retention_manifest "
            "WHERE status='complete' AND line_count>0 AND last_link<>''"
        ).fetchall()
    finally:
        conn.close()
    paths = [(Path(json.loads(key)[1]), count, link) for key, count, link in rows]
    return {
        p.name: (count, link)
        for p, count, link in paths
        if p.parent == folder.resolve()
    }


def main(argv: list[str] | None = None) -> int:
    from ingestion.agent_events import DEFAULT_EVENTS_PATH

    p = argparse.ArgumentParser(description="Manage agent log keys.")
    p.add_argument("command", choices=["retire"])
    p.add_argument("key_id")
    p.add_argument("reason")
    p.add_argument("--log", default=str(DEFAULT_EVENTS_PATH))
    p.add_argument("--db", default=None, help="SQLite path or PostgreSQL URL")
    args = p.parse_args(argv)
    try:
        out = retire(args.key_id, args.reason, Path(args.log), args.db)
    except (ValueError, OSError) as exc:
        print(f"[KEYS] {exc}", file=sys.stderr)
        return 1
    print(
        f"[KEYS] wrote {out}. Now set {args.key_id} to retired in log_keys.yaml and commit both "
        "files. Keep its secret in TIP_PREVIOUS_LOG_KEYS until its last file and session are gone. "
        "After a compromise, first lower each boundary to the last line you still trust."
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
