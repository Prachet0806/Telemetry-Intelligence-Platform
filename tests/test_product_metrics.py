"""Recommendation follow-through and executive-briefing quality metrics."""

import sqlite3
import sys
import types

import pandas as pd
import pytest

from decision.triage_store import init_run, set_status
from reporting import narrative_generator as ng
from reporting.history_store import record_run
from reporting.narrative_log import narrative_quality, record_narrative
from reporting.recommendation_metrics import follow_through, summary

ACTIONS = [
    {
        "id": "HIG-0",
        "title": "Review IAM changes",
        "owner": "security",
        "priority": "P1",
    },
    {"id": "HIG-1", "title": "Notify on-call", "owner": "ops", "priority": "P2"},
]


def _run(db, run_id, ts):
    record_run(run_id, {"Generated At": ts, "Severity": "High"}, {}, db_path=db)
    init_run(run_id, ACTIONS, db_path=db)


def _backdate_done(db, run_id, action_id, changed_at):
    with sqlite3.connect(db) as c:
        c.execute(
            "UPDATE triage_events SET changed_at=? WHERE run_id=? AND action_id=? AND new_status='done'",
            (changed_at, run_id, action_id),
        )


# ---------- follow-through ----------


def test_follow_through_rates_time_to_done_and_skip_reasons(tmp_path):
    db = tmp_path / "h.db"
    _run(db, "r1", "2026-01-01T00:00:00+00:00")
    _run(db, "r2", "2026-01-02T00:00:00+00:00")
    for run, hours in (
        ("r1", "2026-01-01T02:00:00+00:00"),
        ("r2", "2026-01-02T06:00:00+00:00"),
    ):
        set_status(run, "HIG-0", "in_progress", db_path=db)
        set_status(run, "HIG-0", "done", db_path=db)
        _backdate_done(db, run, "HIG-0", hours)
    set_status("r1", "HIG-1", "skipped", db_path=db, reason="duplicate of pager alert")
    set_status("r2", "HIG-1", "skipped", db_path=db, reason="")

    table = follow_through(db_path=db).set_index("title")
    review = table.loc["Review IAM changes"]
    assert (review["recommended"], review["done"], review["done_rate"]) == (2, 2, 1.0)
    assert review["median_hours_to_done"] == pytest.approx(4.0)  # median of 2h and 6h
    notify = table.loc["Notify on-call"]
    assert (notify["skipped"], notify["skip_rate"]) == (2, 1.0)
    assert (
        notify["recent_skip_reasons"] == "duplicate of pager alert"
    )  # blank reasons dropped
    assert pd.isna(notify["median_hours_to_done"])

    s = summary(follow_through(db_path=db))
    assert s["recommended"] == 4
    assert s["done_rate"] == 0.5 and s["skip_rate"] == 0.5 and s["resolved_rate"] == 1.0
    assert s["most_skipped"] == "Notify on-call"


def test_reopened_then_done_uses_first_done_and_open_actions_count(tmp_path):
    db = tmp_path / "h.db"
    _run(db, "r1", "2026-01-01T00:00:00+00:00")
    set_status("r1", "HIG-0", "in_progress", db_path=db)
    set_status("r1", "HIG-0", "done", db_path=db)
    _backdate_done(db, "r1", "HIG-0", "2026-01-01T01:00:00+00:00")
    set_status(
        "r1", "HIG-0", "in_progress", db_path=db
    )  # reopened: no longer counts as done
    table = follow_through(db_path=db).set_index("title")
    assert table.loc["Review IAM changes", "done"] == 0
    assert table.loc["Review IAM changes", "in_progress"] == 1
    assert table.loc["Notify on-call", "open"] == 1
    assert summary(follow_through(db_path=db))["resolved_rate"] == 0.0


def test_follow_through_handles_missing_db_and_tables(tmp_path):
    assert follow_through(db_path=tmp_path / "none.db").empty
    empty_db = tmp_path / "empty.db"
    sqlite3.connect(empty_db).close()
    assert follow_through(db_path=empty_db).empty
    assert summary(follow_through(db_path=empty_db))["done_rate"] is None


def test_time_to_done_is_blank_without_a_run_timestamp(tmp_path):
    db = tmp_path / "h.db"
    init_run("orphan", ACTIONS, db_path=db)  # e.g. history row pruned
    set_status("orphan", "HIG-0", "in_progress", db_path=db)
    set_status("orphan", "HIG-0", "done", db_path=db)
    row = follow_through(db_path=db).set_index("title").loc["Review IAM changes"]
    assert row["done"] == 1
    assert pd.isna(row["median_hours_to_done"])


# ---------- briefing consistency ----------

BRIEF = {
    "Severity": "High",
    "Estimated Financial Exposure": "$250,000.00",
    "Estimated Financial Exposure Raw": 250000.0,
    "Recommended Actions": ["Review IAM changes"],
    "Signal Summary": {"Anomaly Rate": "5%"},
}


@pytest.mark.parametrize(
    "text,passed",
    [
        ("HIGH risk posture with $250,000 of exposure.", True),
        ("High risk; exposure near $250K.", True),
        ("High risk; exposure of 250,000.00 dollars.", True),
        ("High risk; exposure of $2.5M.", False),
        (
            "Moderate posture, but high-risk events reached 5%. Exposure $250,000.",
            False,
        ),
        ("", False),
    ],
)
def test_consistency_check(text, passed):
    assert ng.check_consistency(text, BRIEF)["passed"] is passed


def test_consistency_without_numeric_exposure_checks_severity_only():
    result = ng.check_consistency(
        "High risk.", {"Severity": "High", "Estimated Financial Exposure": "N/A"}
    )
    assert result == {
        "severity_mentioned": True,
        "exposure_mentioned": True,
        "exposure_checked": False,
        "passed": True,
    }


def test_fallback_is_consistent_by_construction(monkeypatch):
    monkeypatch.delenv("GOOGLE_API_KEY", raising=False)
    result = ng.generate_decision_narrative_with_meta(BRIEF)
    assert (result.source, result.fallback_reason, result.latency_ms) == (
        "fallback",
        "no_api_key",
        None,
    )
    assert result.consistency["passed"]
    assert ng.generate_decision_narrative(BRIEF) == result.text


def _fake_genai(monkeypatch, *, text=None, error=None):
    class Models:
        def generate_content(self, model, contents):
            if error:
                raise error
            return types.SimpleNamespace(text=text)

    class Client:
        def __init__(self, api_key):
            self.models = Models()

    google = types.ModuleType("google")
    google.genai = types.SimpleNamespace(Client=Client)
    monkeypatch.setitem(sys.modules, "google", google)
    monkeypatch.setenv("GOOGLE_API_KEY", "test-key")


def test_genai_result_carries_model_latency_and_check(monkeypatch):
    _fake_genai(monkeypatch, text="Our posture is High with $250K at stake.")
    result = ng.generate_decision_narrative_with_meta(BRIEF)
    assert result.source == "genai" and result.fallback_reason is None
    assert result.model == ng.GENAI_NARRATIVE_MODEL and result.latency_ms >= 0
    assert result.consistency["passed"]


@pytest.mark.parametrize(
    "kwargs,reason",
    [
        ({"error": RuntimeError("boom")}, "provider_error"),
        ({"text": "   "}, "empty_response"),
    ],
)
def test_genai_failures_fall_back_with_reason(monkeypatch, kwargs, reason):
    _fake_genai(monkeypatch, **kwargs)
    result = ng.generate_decision_narrative_with_meta(BRIEF)
    assert (result.source, result.fallback_reason) == ("fallback", reason)


# ---------- briefing quality log ----------


def test_narrative_quality_aggregates(tmp_path):
    db = tmp_path / "h.db"
    assert narrative_quality(db_path=db)["briefings"] == 0
    ok = {"severity_mentioned": True, "exposure_mentioned": True}
    bad = {"severity_mentioned": True, "exposure_mentioned": False}
    for latency, check in ((100, ok), (300, bad), (200, ok)):
        record_narrative(
            ng.NarrativeResult("t", "genai", None, "m", latency, check),
            "r1",
            db_path=db,
        )
    record_narrative(
        ng.NarrativeResult("t", "fallback", "no_api_key", None, None, ok),
        "r1",
        db_path=db,
    )
    q = narrative_quality(db_path=db)
    assert q["briefings"] == 4 and q["genai_share"] == 0.75
    assert q["genai_consistency_pass_rate"] == pytest.approx(2 / 3)
    assert q["consistency_pass_rate"] == 0.75
    assert (q["genai_p50_latency_ms"], q["genai_p95_latency_ms"]) == (200, 300)
    assert q["fallback_reasons"] == {"no_api_key": 1}
    with sqlite3.connect(db) as c:  # no briefing text is stored
        columns = [r[1] for r in c.execute("PRAGMA table_info(narrative_events)")]
    assert "text" not in columns
