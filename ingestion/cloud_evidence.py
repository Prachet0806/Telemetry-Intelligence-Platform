"""Durable, tamper-evident storage for CloudTrail events (docs/contracts.md, sections 3 and 9).

The log is the source of truth and ``cloud_verified_events`` is an index built from it. Each page
is appended to the log and then indexed, so a run killed at any point loses nothing: lines the
index lacks are added first, and whatever never reached the log is fetched again.
"""

from __future__ import annotations

import json
import os
from collections import defaultdict
from datetime import datetime, timedelta, timezone
from itertools import chain
from pathlib import Path
from typing import Any, Iterable

from common.env import is_development
from detection.store import DetectionStore
from ingestion.agent_events import (
    EventLog,
    LogIntegrityError,
    file_label,
    log_file_key,
    log_files,
    log_identity,
    previous_log_keys,
    verified_lines,
)
from ingestion.cloudwatch_normalizer import hide_key_ids, normalize_cloudtrail_event
from ingestion.log_keys import KEY_ID

DEFAULT_LOG_PATH = Path(__file__).resolve().parents[1] / "data" / "cloud_evidence"
WATERMARK = "cloudtrail_evidence"

# Mock, fixture, local, CSV and S3 records are never evidence, in any environment.
SOURCE_CLASSES = ("cloudtrail_cwl", "cloudtrail_cwl_data")

# What an event held before the evidence log existed. input_events_sha256 covers exactly these, so it stays comparable.
ORIGINAL_FIELDS = (
    "event_id",
    "timestamp",
    "event_type",
    "actor_type",
    "actor_id",
    "source_ip",
    "region",
    "resource_type",
    "action",
    "risk_level",
    "metadata",
)


def log_path() -> Path:
    return Path(os.getenv("TIP_CLOUD_EVIDENCE") or DEFAULT_LOG_PATH)


def _keys() -> tuple[str, dict[str, str]]:
    """The writing key's ID, and every secret by key ID. Production must have a key."""
    active = os.getenv("TIP_CLOUD_LOG_KEY_ID") or "cloud"
    secret = os.getenv("TIP_CLOUD_LOG_KEY", "")
    if not KEY_ID.fullmatch(active):
        raise ValueError("TIP_CLOUD_LOG_KEY_ID must be a short alphanumeric identifier")
    if not is_development():
        for name in ("TIP_CLOUD_LOG_KEY", "TIP_EVIDENCE_KEY"):
            if not os.getenv(name, "").strip():
                raise ValueError(f"{name} is required in production")
    old = previous_log_keys()
    if active in old:
        raise ValueError(
            "TIP_CLOUD_LOG_KEY_ID also appears in TIP_PREVIOUS_LOG_KEYS; use a new ID"
        )
    return active, {active: secret, **old}


def check_config() -> None:
    _keys()


_ADMIN_POLICIES = ("AdministratorAccess", "IAMFullAccess")


def _grants_admin(raw: dict) -> bool:
    """Whether an IAM call gave someone every action, or every IAM action, on everything.

    "Everything except ..." (NotAction, NotResource) counts as everything. Worked out here
    because the policy text itself is not stored.
    """
    params = raw.get("requestParameters")
    if raw.get("eventSource") != "iam.amazonaws.com" or not isinstance(params, dict):
        return False
    name = str(raw.get("eventName"))
    if name.startswith("Attach"):
        arn = str(params.get("policyArn"))
        return ":iam::aws:policy/" in arn and arn.endswith(_ADMIN_POLICIES)
    if not name.startswith(("Put", "CreatePolicy")) or "policyDocument" not in params:
        return False
    try:
        statements = json.loads(params["policyDocument"])["Statement"]
    except (ValueError, TypeError, KeyError):
        return False

    def listed(statement: dict, key: str) -> list:
        value = statement.get(key, [])
        return value if isinstance(value, list) else [value]

    return any(
        isinstance(s, dict)
        and s.get("Effect") == "Allow"
        and ("NotResource" in s or "*" in listed(s, "Resource"))
        and (
            "NotAction" in s
            or any(str(a).lower() in ("*", "*:*", "iam:*") for a in listed(s, "Action"))
        )
        for s in (statements if isinstance(statements, list) else [statements])
    )


def cloud_record(
    raw: dict, source_class: str, provenance: dict[str, Any]
) -> dict | None:
    """The stored form of one CloudTrail record, or None when it can't be evidence.

    Only CloudTrail's own IDs identify an event, so a record without them is refused here; the
    model path still uses it under a derived ID.
    """
    event = normalize_cloudtrail_event(raw)
    if event is None or not event["recipient_account_id"]:
        return None
    if not isinstance(raw.get("eventID"), str) or not raw["eventID"]:
        return None
    category = raw.get("eventCategory")
    record = {
        **event,
        "source_class": "cloudtrail_cwl_data" if category == "Data" else source_class,
        "provenance": provenance,
        "cloudtrail": {
            "event_source": raw.get("eventSource"),
            "event_type": raw.get("eventType"),
            "event_category": category,
            "error_code": raw.get("errorCode"),
            "read_only": raw.get("readOnly"),
            "from_console": raw.get("sessionCredentialFromConsole") == "true",
            "grants_admin": _grants_admin(raw),
        },
    }
    return json.loads(hide_key_ids(json.dumps(record)))


def _validate(record: dict) -> dict:
    principal = record.get("principal")
    if (
        record.get("source_class") not in SOURCE_CLASSES
        or not isinstance(principal, dict)
        or any(
            not isinstance(record.get(k), str) or not record[k]
            for k in ("event_id", "recipient_account_id", "event_time_utc")
        )
        or any(
            not isinstance(principal.get(k), str)
            for k in ("issuer_arn", "session_instance", "source_identity")
        )
    ):
        raise ValueError("not a cloud evidence record")
    return record


def _add_to_index(
    store: DetectionStore, file_key: str, first_line: int, records: list[dict]
) -> None:
    now = datetime.now(timezone.utc).isoformat()
    store.conn.executemany(
        "INSERT INTO cloud_verified_events(recipient_account_id,event_id,event_time,indexed_at,"
        "issuer_arn,session_instance,source_identity,log_file,line_number,payload) "
        "VALUES(?,?,?,?,?,?,?,?,?,?) ON CONFLICT DO NOTHING",
        [
            (
                r["recipient_account_id"],
                r["event_id"],
                r["event_time_utc"],
                now,
                r["principal"]["issuer_arn"],
                r["principal"]["session_instance"],
                r["principal"]["source_identity"],
                file_key,
                line_number,
                json.dumps(r),
            )
            for line_number, r in enumerate(records, first_line)
        ],
    )


def _catch_up(
    store: DetectionStore, log: Path, keys: dict[str, str]
) -> dict[Path, str]:
    """Index every verified line the index lacks. Returns the problem of each file that has one.

    A file unchanged since it was last verified is read again only once a day.
    """
    problems: dict[Path, str] = {}
    now = datetime.now(timezone.utc)
    cutoff = (now - timedelta(days=1)).isoformat()
    for file in log_files(log):
        file_key, label = log_file_key(log, file), file_label(log, file)
        identity = log_identity(file, "cloud")
        checkpoint = store.log_checkpoint(file_key)
        if checkpoint and checkpoint[0] == identity and checkpoint[3] >= cutoff:
            continue
        known, head = (checkpoint[4], checkpoint[5]) if checkpoint else (0, "")
        key_id = file.parent.name
        records, line_number, link = [], 0, ""
        try:
            if file.parent == log or key_id not in keys:
                raise LogIntegrityError(f"{key_id} is not a configured cloud log key")
            for line_number, line, link in verified_lines(
                file,
                (known, head) if known else None,
                recover=True,
                keys={key_id: keys[key_id]},
            ):
                if line_number > known:
                    records.append(_validate(json.loads(line)))
        except (ValueError, OSError) as exc:
            problems[file] = f"{label}: {exc}"
            continue
        _add_to_index(store, file_key, known + 1, records)
        store.save_checkpoints(
            [(file_key, identity, line_number, 0, now.isoformat(), line_number, link)]
        )
    for name in store.missing_logs(str(log.resolve())):
        problems[Path(name)] = (
            f"{file_label(log.resolve(), Path(name))}: log file is missing and was not "
            "removed by retention"
        )
    return problems


def _indexed(store: DetectionStore, records: list[dict]) -> set[tuple[str, str]]:
    by_account: dict[str, list[str]] = defaultdict(list)
    for r in records:
        by_account[r["recipient_account_id"]].append(r["event_id"])
    found: set[tuple[str, str]] = set()
    for account, ids in by_account.items():
        for i in range(0, len(ids), 500):
            part = ids[i : i + 500]
            marks = ",".join("?" * len(part))
            found.update(
                (account, row[0])
                for row in store.conn.execute(
                    "SELECT event_id FROM cloud_verified_events WHERE recipient_account_id=? "
                    f"AND event_id IN ({marks})",  # nosec B608
                    (account, *part),
                )
            )
    return found


def _store_page(
    store: DetectionStore,
    log: Path,
    records: list[dict],
    problems: dict[Path, str],
) -> int:
    """One transaction: catch up, drop known events, append the rest, index them."""
    active, keys = _keys()
    writer = EventLog(log, key=(active, keys[active]), validate=_validate)
    with store.conn:
        store.lock_run()  # a second ingester waits, then sees these events as known
        problems.update(_catch_up(store, log, keys))
        known, fresh = _indexed(store, records), []
        for r in records:
            identity = (r["recipient_account_id"], r["event_id"])
            if identity not in known:
                known.add(identity)
                fresh.append(r)
        if not fresh:
            return 0
        damaged = problems.get(writer.target())
        if damaged:
            # Nothing is lost by stopping: the watermark stays, so these are fetched again.
            raise LogIntegrityError(
                f"{damaged}. Move the file aside and acknowledge it before cloud events can be stored"
            )
        file, links = writer.append_many(fresh)
        file_key = log_file_key(log, file)
        checkpoint = store.log_checkpoint(file_key)
        before = checkpoint[4] if checkpoint else 0
        count = before + len(links)
        if file.with_suffix(".chain").stat().st_size != count * 65:
            raise LogIntegrityError(
                f"{file_label(log, file)}: changed while it was being written"
            )
        _add_to_index(store, file_key, before + 1, fresh)
        now = datetime.now(timezone.utc).isoformat()
        store.save_checkpoints(
            [
                (
                    file_key,
                    log_identity(file, "cloud"),
                    count,
                    0,
                    # Appending is not verifying: the daily recheck stays due.
                    checkpoint[3] if checkpoint else now,
                    count,
                    links[-1],
                )
            ]
        )
    return len(fresh)


def ingest(
    pages: Iterable[list],
    *,
    db=None,
    log: str | Path | None = None,
    source_class: str,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Store pages of raw CloudTrail records; each page is durable before the next is read.

    A page item is a record, or ``(record, time it was delivered)``. Events already stored are
    skipped, whichever trail or run they came from.
    """
    if source_class not in SOURCE_CLASSES:
        raise ValueError(f"{source_class} records can't be production cloud evidence")
    path = Path(log) if log else log_path()
    result: dict[str, Any] = {"stored": 0, "duplicates": 0, "rejected": 0}
    problems: dict[Path, str] = {}
    store = DetectionStore(db)
    try:
        # The first, empty page indexes what an interrupted run left behind.
        for page in chain([[]], pages):
            records = []
            for item in page:
                raw, delivered = item if isinstance(item, tuple) else (item, None)
                record = cloud_record(
                    raw, source_class, {**(provenance or {}), "delivered_at": delivered}
                )
                if record is None:
                    result["rejected"] += 1
                else:
                    records.append(record)
            stored = _store_page(store, path, records, problems)
            result["stored"] += stored
            result["duplicates"] += len(records) - stored
    finally:
        try:
            if problems:
                from detection.run import report_integrity

                report_integrity(store, path, list(problems.values()), db)
        finally:
            store.close()
    result["problems"] = list(problems.values())
    return result


def stored_events(db=None, *, since: str = "") -> list[dict]:
    """Verified cloud events in log order, from an event time on."""
    store = DetectionStore(db)
    try:
        return [
            json.loads(row[0])
            for row in store.conn.execute(
                "SELECT payload FROM cloud_verified_events WHERE event_time>=? "
                "ORDER BY log_file,line_number",
                (since,),
            )
        ]
    finally:
        store.close()
