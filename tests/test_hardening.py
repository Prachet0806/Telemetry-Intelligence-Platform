"""Audit follow-ups: findings filter, https-only alerts, triage race, password compare, config reload."""

import os
import time

import pytest


def test_findings_filter_by_agent_in_sql(tmp_path):
    """#12: newer findings of other agents must not hide this agent's."""
    from detection.detectors import Finding
    from detection.store import DetectionStore, read_findings

    db = tmp_path / "d.db"
    store = DetectionStore(db)
    mk = lambda agent, key, t: Finding(
        "AGT-001",
        "1",
        "t",
        "high",
        "high",
        agent,
        key,
        "r",  # noqa: E731
        ["e"],
        ["x"],
        t,
        t,
    )
    from collections import Counter

    store.commit_run(
        [],
        [mk("quiet", "q", "2026-01-01T00:00:00+00:00")]
        + [mk("busy", f"b{i}", f"2026-02-01T00:00:{i:02d}+00:00") for i in range(5)],
        rate_counts=Counter(),
        bigrams=Counter(),
        executions=set(),
        tool_hashes={},
    )
    store.close()
    assert read_findings(db, limit=3) and all(
        f["agent_id"] == "busy" for f in read_findings(db, limit=3)
    )
    assert [f["agent_id"] for f in read_findings(db, limit=3, agent_id="quiet")] == [
        "quiet"
    ]


def test_webhooks_must_use_https():
    """#13: an http:// webhook would send alert content and its token in clear text."""
    from reporting.notifications import _is_url_allowed

    assert not _is_url_allowed("http://hooks.slack.com/services/T000/B000/secret")


def test_triage_refuses_a_stale_transition(tmp_path, monkeypatch):
    """A second user acting on an outdated status is refused, not logged as a false transition."""
    import sqlite3

    from decision import triage_store as ts

    db = tmp_path / "t.db"
    ts.init_run("r1", [{"id": "a1", "title": "t"}], db_path=db)
    real_conn = ts._conn

    class RacingConn:
        """Another user moves the action to in_progress right after our SELECT."""

        def __init__(self, c):
            self.c = c

        def __enter__(self):
            self.c.__enter__()
            return self

        def __exit__(self, *exc):
            return self.c.__exit__(*exc)

        def execute(self, sql, params=()):
            result = self.c.execute(sql, params)
            if sql.lstrip().upper().startswith("SELECT"):
                other = sqlite3.connect(db)
                other.execute("UPDATE triage SET status='in_progress'")
                other.commit()
                other.close()
            return result

    def conn_with_concurrent_edit(db_path=None):
        return RacingConn(real_conn(db_path))

    monkeypatch.setattr(ts, "_conn", conn_with_concurrent_edit)
    with pytest.raises(ValueError, match="concurrently"):
        ts.set_status("r1", "a1", "skipped", db_path=db, actor="u2")
    monkeypatch.setattr(ts, "_conn", real_conn)
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT COUNT(*) FROM triage_events").fetchone()[0] == 0


def test_password_check_is_constant_time(monkeypatch):
    import dashboard.auth as auth

    calls = []
    real = auth.hmac.compare_digest
    monkeypatch.setattr(
        auth.hmac, "compare_digest", lambda a, b: calls.append(1) or real(a, b)
    )
    monkeypatch.setenv("DASH_PASS_ADMIN", "s3cret")
    assert auth.check_login("admin", "s3cret") == "admin"
    assert auth.check_login("admin", "wrong") is None
    assert len(calls) == 2


def test_config_reloads_when_the_file_changes(tmp_path):
    from decision.config_cache import reload_on_change

    p = tmp_path / "c.yaml"
    p.write_text("1", encoding="utf-8")
    reads = []

    @reload_on_change(p)
    def load():
        reads.append(1)
        return p.read_text(encoding="utf-8")

    assert load() == "1" and load() == "1" and len(reads) == 1  # cached
    p.write_text("2", encoding="utf-8")
    os.utime(
        p, ns=(time.time_ns(), time.time_ns() + 10**9)
    )  # make sure the mtime moves
    assert load() == "2" and len(reads) == 2
