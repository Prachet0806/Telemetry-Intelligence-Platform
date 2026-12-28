# ingestion/cloudwatch_connector.py
"""
AWS CloudWatch Logs connector.

Fetches raw log events from a CloudWatch Log Group (typically a CloudTrail
destination) using boto3.  An empty list means the query matched nothing.
Failures raise: ``ValueError`` for invalid arguments or time windows (fatal),
``CloudWatchFetchError`` when AWS could not be queried (callers may fall back).
"""

from __future__ import annotations

import json
import logging
import os
import time
from datetime import datetime, timedelta, timezone
from typing import Any, Callable

logger = logging.getLogger(__name__)


class EventLimitExceeded(ValueError):
    """Raised when a query exceeds its configured cap instead of truncating silently."""


class CloudWatchFetchError(RuntimeError):
    """CloudWatch could not be queried; distinct from a query that matched nothing."""


class EvidenceStoreError(ValueError):
    """Fetched events could not be stored. Never a reason to fall back to other data."""


class CloudWatchFetch(list):
    """Parsed CloudTrail records plus an account of every log message seen.

    ``malformed`` identifies (log stream and event id, never content) messages that were
    not JSON or had no record list; ``max_time`` is the newest log-event time, so even a
    batch with nothing usable can move the watermark past itself.
    """

    def __init__(self):
        super().__init__()
        self.messages = 0
        self.known = 0  # records an earlier run already processed
        self.malformed: list[str] = []
        self.max_time: str | None = None


def pd_to_ms(v) -> float:
    """Parse ISO str / datetime to epoch ms."""
    from datetime import datetime as _dt

    if isinstance(v, (int, float)):
        return float(v)
    if isinstance(v, str):
        v = _dt.fromisoformat(v.replace("Z", "+00:00"))
    if isinstance(v, datetime):
        if v.tzinfo is None:
            v = v.replace(tzinfo=timezone.utc)
        return v.timestamp() * 1000
    raise ValueError(f"bad time {v!r}")


def _make_session(region: str):
    """Create a boto3 session, letting boto3 resolve credentials from the
    standard chain: env vars → ~/.aws/credentials → instance profile."""
    import boto3  # local import so missing boto3 doesn't break the module

    return boto3.Session(region_name=region)


def is_cloudwatch_available(log_group: str, region: str) -> bool:
    """
    Quick probe: can we reach CloudWatch and does the log group exist?

    Returns False (never raises) on any boto3 / credential error.
    """
    try:
        session = _make_session(region)
        client = session.client("logs")
        # Ask AWS for an exact-name pattern; prefix pagination can return many
        # unrelated groups and makes a health probe needlessly expensive.
        response = client.describe_log_groups(logGroupNamePattern=log_group)
        return any(
            group.get("logGroupName") == log_group
            for group in response.get("logGroups", [])
        )
    except Exception as exc:
        logger.debug("CloudWatch availability check failed: %s", exc)
        return False


def fetch_cloudwatch_events(
    log_group: str,
    lookback_hours: int = 24,
    max_events: int = 5000,
    region: str | None = None,
    filter_pattern: str = "",
    start_time=None,
    end_time=None,
    on_page: Callable[[list[tuple[dict, str | None]]], None] | None = None,
    count_known: Callable[[list[dict]], int] | None = None,
) -> list[dict[str, Any]]:
    """
    Fetch raw CloudTrail log events from a CloudWatch Logs group.

    Parameters
    ----------
    log_group : str
        CloudWatch Log Group name.
    lookback_hours : int
        How far back to query (relative to now UTC).
    max_events : int
        Hard ceiling on new events returned (across all pagination pages).
    region : str | None
        AWS region. Defaults to AWS_DEFAULT_REGION env var, then 'us-east-1'.
    filter_pattern : str
        Optional CloudWatch filter/metric pattern string.
    on_page : callable | None
        Called with each page's (record, delivery time) pairs before the next page is
        requested, and before ``max_events`` can stop the fetch.
    count_known : callable | None
        How many of a page's records earlier runs processed. ``max_events`` ignores those, so
        the overlap with the previous window cannot use up the limit.

    Returns
    -------
    list[dict] — parsed CloudTrail event dicts ready for normalisation;
                 empty only when the query genuinely matched no events.

    Raises
    ------
    ValueError — invalid arguments, unparseable or inverted time window.
    EventLimitExceeded — more than ``max_events`` matched (no partial batch).
    CloudWatchFetchError — boto3 missing, credentials, AWS or network failure.
    """
    if region is None:
        region = os.getenv("AWS_DEFAULT_REGION", "us-east-1")

    if not isinstance(log_group, str) or not log_group.strip():
        raise ValueError(f"Invalid log_group {log_group!r}")
    if not isinstance(lookback_hours, (int, float)) or lookback_hours <= 0:
        raise ValueError(f"Invalid lookback_hours {lookback_hours!r}")
    if not isinstance(max_events, (int, float)) or int(max_events) <= 0:
        raise ValueError(f"Invalid max_events {max_events!r}")
    max_events = int(max_events)
    if not isinstance(filter_pattern, str):
        raise ValueError(f"Invalid filter_pattern {filter_pattern!r}")

    now = datetime.now(timezone.utc)
    start_ms = int((now - timedelta(hours=lookback_hours)).timestamp() * 1000)
    end_ms = int(now.timestamp() * 1000)
    # Incremental watermark override (#2): an explicit window wins over lookback,
    # and a bad one is fatal rather than silently widening to the lookback window.
    try:
        if start_time is not None:
            start_ms = int(pd_to_ms(start_time))
        if end_time is not None:
            end_ms = int(pd_to_ms(end_time))
    except (ValueError, TypeError) as exc:
        raise ValueError(
            f"Invalid CloudWatch time window start={start_time!r} end={end_time!r}"
        ) from exc
    if start_ms >= end_ms:
        raise ValueError(
            f"CloudWatch time window is empty or inverted: start={start_time!r} end={end_time!r}"
        )

    try:
        session = _make_session(region)
        client = session.client("logs")

        raw_events = CloudWatchFetch()
        kwargs: dict[str, Any] = {
            "logGroupName": log_group,
            "startTime": start_ms,
            "endTime": end_ms,
            "limit": min(max_events, 10000),
        }
        if filter_pattern:
            kwargs["filterPattern"] = filter_pattern

        logger.info(
            "Fetching CloudWatch events from '%s' (last %d hours, max %d)...",
            log_group,
            lookback_hours,
            max_events,
        )

        # Paginate through results (break on repeated tokens; backoff on throttle)
        import random as _random

        seen_tokens: set[str] = set()
        backoff = 0.2
        while True:
            try:
                resp = client.filter_log_events(**kwargs)
            except Exception as exc:
                name = type(exc).__name__
                if "Throttl" in name or "RateExceeded" in name:
                    if backoff > 5:
                        raise
                    time.sleep(backoff + _random.uniform(0, 0.2))
                    backoff *= 2
                    continue
                raise
            page: list[tuple[dict, str | None]] = []
            for log_event in resp.get("events", []):
                raw_events.messages += 1
                if not isinstance(log_event, dict):
                    raw_events.malformed.append("<non-object log event>")
                    continue
                ident = f"{log_event.get('logStreamName', '?')}/{log_event.get('eventId', '?')}"
                ts = log_event.get("timestamp")
                if isinstance(ts, (int, float)):
                    iso = datetime.fromtimestamp(ts / 1000, tz=timezone.utc).isoformat()
                    raw_events.max_time = max(raw_events.max_time or iso, iso)
                message = log_event.get("message")
                try:
                    body = json.loads(message) if isinstance(message, str) else None
                except (json.JSONDecodeError, TypeError):
                    body = None
                if isinstance(body, dict):
                    records = body.get("Records", [body])
                    records = [body] if records is None else records
                elif isinstance(body, list):
                    records = body
                else:
                    records = None
                if not isinstance(records, list) or not all(
                    isinstance(r, dict) for r in records
                ):
                    raw_events.malformed.append(
                        ident
                    )  # counted and identified, never silently dropped
                    continue
                raw_events.extend(records)
                received = log_event.get("ingestionTime")
                delivered = (
                    datetime.fromtimestamp(received / 1000, tz=timezone.utc).isoformat()
                    if isinstance(received, (int, float))
                    else None
                )
                page.extend((r, delivered) for r in records)
            if count_known:
                raw_events.known += count_known([r for r, _ in page])
            new = len(raw_events) - raw_events.known

            if on_page:
                on_page(page)
            if new > max_events:
                raise EventLimitExceeded(
                    f"CloudWatch query exceeded max_events={max_events}; "
                    "no partial batch was returned. Increase the limit or narrow the time window."
                )

            next_token = resp.get("nextToken")
            if new >= max_events and next_token:
                raise EventLimitExceeded(
                    f"CloudWatch query reached max_events={max_events} with more pages available; "
                    "no partial batch was returned. Increase the limit or narrow the time window."
                )
            if next_token in seen_tokens:
                # Pages may be missing: never return a partial batch as a complete one.
                raise CloudWatchFetchError(
                    "CloudWatch repeated a pagination token; the fetch is incomplete"
                )
            if not next_token:
                break
            seen_tokens.add(next_token)
            kwargs["nextToken"] = next_token
            time.sleep(0.1)  # light rate-limit courtesy pause
            backoff = 0.2

        logger.info("Fetched %d raw CloudTrail events.", len(raw_events))
        return raw_events

    except ImportError as exc:
        raise CloudWatchFetchError("boto3 is not installed") from exc
    except (EventLimitExceeded, CloudWatchFetchError, EvidenceStoreError):
        raise
    except Exception as exc:
        # Covers: NoCredentialsError, ClientError, EndpointResolutionError, etc.
        raise CloudWatchFetchError(
            f"CloudWatch fetch failed ({type(exc).__name__}: {exc})"
        ) from exc
