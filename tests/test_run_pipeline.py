"""
Pipeline wiring tests.

run_pipeline.py used to execute the entire pipeline at import time (no
main() guard), making it unimportable and untestable. These tests pin the
fixed behaviour: import is side-effect free; main() is the only entrypoint.
"""

import pytest

from scripts import run_pipeline as rp


def test_import_has_no_side_effects():
    # Importing must not create artifacts or raise; module exposes main().
    assert callable(rp.main)
    assert rp.PROJECT_ROOT.exists()


def test_main_aborts_on_empty_ingestion(monkeypatch):
    import pandas as pd

    monkeypatch.setattr(
        rp,
        "load_telemetry_auto",
        lambda raw_path, rejected_path, **kwargs: (
            pd.DataFrame(),
            {"data_source": "local"},
        ),
    )

    # Empty ingestion returns a non-zero exit code (no traceback).
    assert rp.main([]) == 1


def test_input_hash_is_full_content_hash():
    """TIP-01: provenance is a full SHA-256 of event content, never a count."""
    a = [{"event_id": "1", "actor": "x"}]
    b = [{"event_id": "1", "actor": "y"}]
    assert len(rp._hash_events(a)) == 64
    assert rp._hash_events(a) == rp._hash_events([{"actor": "x", "event_id": "1"}])
    assert rp._hash_events(a) != rp._hash_events(b)
    assert rp._hash_events([]) is None


def test_manifest_lists_only_existing_artifacts_with_hashes(tmp_path):
    """TIP-01/13: a missing supervised model is not listed; every artifact is hashed."""
    (tmp_path / "metrics.json").write_text("{}", encoding="utf-8")
    (tmp_path / "unsupervised_model.joblib").write_bytes(b"model")
    meta = {
        "pipeline_version": "x",
        "input_events_sha256": "abc",
        "config_hashes": rp._config_hashes(),
    }
    m = rp._build_manifest(
        tmp_path, run_id="r1", generated_at="now", source="local", run_metadata=meta
    )
    assert set(m["artifacts"]) == {"metrics.json", "unsupervised_model.joblib"}
    assert all(len(h) == 64 for h in m["artifacts"].values())
    assert m["input_events_sha256"] == "abc"
    assert {"drift", "severity_weights", "detection"} <= set(m["config_hashes"])


def test_lease_allows_one_holder_and_frees_on_release_or_expiry(tmp_path):
    """Audit #5: two runs at once must not both proceed."""
    from reporting.history_store import acquire_lease, release_lease

    db = tmp_path / "h.db"
    assert acquire_lease("pipeline", "a", 3600, db_path=db)
    assert not acquire_lease("pipeline", "b", 3600, db_path=db)
    assert acquire_lease("pipeline", "a", 3600, db_path=db)  # holder may renew
    release_lease("pipeline", "a", db_path=db)
    assert acquire_lease(
        "pipeline", "b", -1, db_path=db
    )  # already expired (0 can tie on coarse clocks)
    assert acquire_lease("pipeline", "c", 3600, db_path=db)  # b's lease already expired


def test_main_skips_when_another_run_holds_the_lease(monkeypatch):
    from reporting.history_store import acquire_lease

    assert acquire_lease(rp.LEASE_NAME, "other-process", 3600)
    monkeypatch.setattr(rp, "_run", lambda args: pytest.fail("must not run"))
    assert rp.main(["--offline"]) == rp.EXIT_BUSY


def test_main_releases_the_lease_even_when_the_run_fails(monkeypatch):
    from reporting.history_store import acquire_lease

    def boom(args):
        raise RuntimeError("crash")

    monkeypatch.setattr(rp, "_run", boom)
    with pytest.raises(RuntimeError):
        rp.main(["--offline"])
    assert acquire_lease(rp.LEASE_NAME, "next-run", 3600)


def test_checkpoint_advances_past_rejected_events(tmp_path, monkeypatch):
    """Audit #2: one invalid or skipped CloudTrail record must not freeze the checkpoint."""
    import pandas as pd

    from reporting.history_store import get_watermark, processed_event_ids

    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(tmp_path / "h.db"))
    df = pd.DataFrame(
        {
            "event_id": ["e1", "e2"],
            "timestamp": ["2026-12-01T10:00:00Z", "2026-12-01T11:00:00Z"],
        }
    )
    stats = {
        "data_source": "cloudwatch",
        "invalid_events": 1,
        "cloudwatch_normalization_skipped": 2,
    }
    metrics = {"unsupervised": {"anomaly_rate": 0.0}}
    payload = {"high_risk_percentage": 0.0, "total_events": 2}
    assert (
        rp._persist("r1", {"Severity": "Low"}, metrics, payload, [], df, stats) is None
    )
    assert get_watermark("cloudwatch").startswith("2026-12-01T11:00:00")
    assert processed_event_ids("cloudwatch", ["e1", "e2"]) == {"e1", "e2"}


def test_lease_heartbeat_keeps_a_long_run_exclusive(monkeypatch):
    """Review P2-07: a run longer than the TTL keeps its lease, because it renews it."""
    import time

    from reporting.history_store import acquire_lease

    monkeypatch.setattr(rp, "LEASE_TTL_SECONDS", 0.3)
    monkeypatch.setattr(rp, "LEASE_RENEW_SECONDS", 0.05)
    competitor = []

    def long_run(args):
        time.sleep(
            0.8
        )  # well past the TTL: without renewal the lease would have expired
        competitor.append(acquire_lease(rp.LEASE_NAME, "competitor", 60))
        return 0

    monkeypatch.setattr(rp, "_run", long_run)
    assert rp.main(["--offline"]) == 0
    assert competitor == [False] and not rp._LEASE_LOST.is_set()
    assert acquire_lease(rp.LEASE_NAME, "next", 60)  # released afterwards


def test_publication_refused_after_lease_loss(monkeypatch, tmp_path):
    rp._LEASE_LOST.set()
    try:
        monkeypatch.setattr(rp, "_LEASE_LOST", rp._LEASE_LOST)
        monkeypatch.setenv("APP_ENV", "development")
        assert (
            rp._run(
                rp._parse_args(
                    ["--offline", "--skip-alerts", "--output-dir", str(tmp_path)]
                )
            )
            == 1
        )
        assert not (tmp_path / "latest.json").exists()
    finally:
        rp._LEASE_LOST.clear()
