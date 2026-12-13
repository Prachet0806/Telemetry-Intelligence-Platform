"""
Pipeline wiring tests.

run_pipeline.py used to execute the entire pipeline at import time (no
main() guard), making it unimportable and untestable. These tests pin the
fixed behaviour: import is side-effect free; main() is the only entrypoint.
"""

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
