"""Review P1-14..P1-18: checkpoint state errors, incomplete pages, malformed and rejected records."""

import json
import sqlite3

import pandas as pd
import pytest

from ingestion import cloudwatch_connector as cwc
from ingestion import source_router
from reporting import history_store as hs


class _LockedConn:
    def execute(self, *a, **k):
        raise sqlite3.OperationalError("database is locked")

    def close(self):
        pass


class _NoTableConn(_LockedConn):
    def execute(self, *a, **k):
        raise sqlite3.OperationalError("no such table: watermark")


def test_watermark_read_failure_is_not_no_watermark(monkeypatch):
    monkeypatch.setattr(hs, "_read_conn", lambda db=None: _LockedConn())
    with pytest.raises(hs.StateStoreError):
        hs.get_watermark()
    monkeypatch.setattr(hs, "_read_conn", lambda db=None: _NoTableConn())
    assert hs.get_watermark() is None  # genuinely no state yet


def test_dedupe_read_failure_is_not_nothing_processed(monkeypatch):
    monkeypatch.setattr(hs, "_read_conn", lambda db=None: _LockedConn())
    with pytest.raises(hs.StateStoreError):
        hs.processed_event_ids("cloudwatch", ["e1"])
    monkeypatch.setattr(hs, "_read_conn", lambda db=None: _NoTableConn())
    assert hs.processed_event_ids("cloudwatch", ["e1"]) == set()


def test_unreadable_watermark_stops_ingestion_instead_of_falling_back(
    tmp_path, monkeypatch
):
    from tests.conftest import make_valid_event

    raw = tmp_path / "t.json"
    raw.write_text(json.dumps([make_valid_event()]), encoding="utf-8")
    monkeypatch.setattr(source_router, "is_cloudwatch_available", lambda lg, r: True)
    monkeypatch.setattr(hs, "_read_conn", lambda db=None: _LockedConn())
    monkeypatch.setattr(
        source_router,
        "fetch_cloudwatch_events",
        lambda **kw: pytest.fail("must not fetch"),
    )
    with pytest.raises(hs.StateStoreError):
        source_router.load_telemetry_auto(
            raw_path=str(raw)
        )  # even in development: no lookback fallback


class _Pages:
    def __init__(self, pages):
        self.pages = list(pages)

    def filter_log_events(self, **kw):
        return self.pages.pop(0)


def _fetch(monkeypatch, pages):
    client = _Pages(pages)
    monkeypatch.setattr(
        cwc,
        "_make_session",
        lambda region: type("S", (), {"client": lambda self, s: client})(),
    )
    return cwc.fetch_cloudwatch_events("g", region="us-east-1", max_events=100)


def _msg(body, eid, ts=1_765_000_000_000):
    return {
        "message": body if isinstance(body, str) else json.dumps(body),
        "eventId": eid,
        "logStreamName": "stream-1",
        "timestamp": ts,
    }


def test_repeated_pagination_token_is_an_incomplete_fetch(monkeypatch):
    page = {
        "events": [
            _msg(
                {"eventID": "a", "eventName": "X", "eventTime": "2026-12-01T00:00:00Z"},
                "1",
            )
        ],
        "nextToken": "t1",
    }
    with pytest.raises(cwc.CloudWatchFetchError, match="pagination"):
        _fetch(monkeypatch, [page, dict(page)])


def test_malformed_messages_are_counted_and_identified(monkeypatch):
    good = {
        "Records": [
            {"eventID": "a", "eventName": "X", "eventTime": "2026-12-01T00:00:00Z"}
        ]
    }
    out = _fetch(
        monkeypatch,
        [
            {
                "events": [
                    _msg(good, "1", ts=1_765_000_000_000),
                    _msg("not json", "2"),
                    _msg({"Records": "nope"}, "3"),
                    _msg(json.dumps(42), "4", ts=1_765_000_009_000),
                ]
            }
        ],
    )
    assert len(out) == 1 and out.messages == 4
    assert out.malformed == ["stream-1/2", "stream-1/3", "stream-1/4"]
    assert out.max_time.startswith(
        "2025-12-06"
    )  # newest log-event time, malformed ones included
    assert "not json" not in json.dumps(
        out.malformed
    )  # identifiers only, never content


def _batch(monkeypatch, tmp_path, records, malformed=()):
    fetch = cwc.CloudWatchFetch()
    fetch.extend(records)
    fetch.messages = len(records) + len(malformed)
    fetch.malformed = list(malformed)
    fetch.max_time = "2026-12-01T10:00:00+00:00"
    monkeypatch.setattr(source_router, "is_cloudwatch_available", lambda lg, r: True)
    monkeypatch.setattr(source_router, "fetch_cloudwatch_events", lambda **kw: fetch)
    return source_router.load_telemetry_auto(
        raw_path=str(tmp_path / "cache.json"), persist_cache=False
    )


def test_every_source_record_is_accepted_or_rejected_with_a_reason(
    tmp_path, monkeypatch
):
    good = {
        "eventID": "ok-1",
        "eventName": "ConsoleLogin",
        "eventSource": "signin.amazonaws.com",
        "eventTime": "2026-12-01T09:00:00Z",
        "sourceIPAddress": "1.2.3.4",
        "awsRegion": "us-east-1",
        "userIdentity": {"type": "IAMUser", "userName": "bob"},
    }
    unnormalizable = {
        "eventID": "bad-1",
        "eventTime": "2026-12-01T09:01:00Z",
    }  # no eventName
    df, stats = _batch(
        monkeypatch, tmp_path, [good, unnormalizable], malformed=["stream-1/9"]
    )
    assert list(df["event_id"]) == ["ok-1"]
    assert stats["cloudwatch_rejected"] == [
        ("bad-1", "2026-12-01T09:01:00Z", "normalization_failed")
    ]
    assert (stats["cloudwatch_messages"], stats["cloudwatch_malformed_messages"]) == (
        3,
        1,
    )


def test_all_rejected_batch_advances_the_checkpoint(tmp_path, monkeypatch):
    from scripts import run_pipeline as rp

    stats = {
        "data_source": "cloudwatch",
        "cloudwatch_rejected": [
            ("bad-1", "2026-12-01T09:01:00Z", "normalization_failed")
        ],
        "cloudwatch_malformed_messages": 2,
        "cloudwatch_max_event_time": "2026-12-01T10:00:00+00:00",
        "total_events": 0,
        "valid_events": 0,
        "invalid_events": 0,
    }
    monkeypatch.setattr(rp, "_ingest", lambda *a: (pd.DataFrame(), stats))
    assert rp.main(["--offline", "--skip-alerts", "--output-dir", str(tmp_path)]) == 0
    db = tmp_path / "history.db"
    assert hs.get_watermark(db_path=db).startswith("2026-12-01T10:00:00")
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT event_id, reason FROM source_rejects").fetchall() == [
            ("bad-1", "normalization_failed")
        ]


def test_dry_run_does_not_commit_an_all_rejected_batch(tmp_path, monkeypatch):
    from scripts import run_pipeline as rp

    stats = {
        "data_source": "cloudwatch",
        "cloudwatch_rejected": [("bad-1", None, "x")],
        "cloudwatch_max_event_time": "2026-12-01T10:00:00+00:00",
    }
    monkeypatch.setattr(rp, "_ingest", lambda *a: (pd.DataFrame(), stats))
    assert rp.main(["--offline", "--dry-run", "--output-dir", str(tmp_path)]) == 0
    assert not (tmp_path / "history.db").exists()


def test_manifest_reports_ingestion_counts(tmp_path):
    from scripts import run_pipeline as rp

    (tmp_path / "metrics.json").write_text("{}", encoding="utf-8")
    m = rp._build_manifest(
        tmp_path,
        run_id="r",
        generated_at="now",
        source="cloudwatch",
        run_metadata={},
        ingest_stats={
            "total_events": 5,
            "valid_events": 3,
            "invalid_events": 1,
            "cloudwatch_malformed_messages": 2,
            "unrelated": 9,
        },
    )
    assert m["ingestion"] == {
        "total_events": 5,
        "valid_events": 3,
        "invalid_events": 1,
        "cloudwatch_malformed_messages": 2,
    }
