"""Review P1-12 / P2-02: baseline configuration is pinned, learning is audited, resets are explicit."""

import pytest

from detection.run import main, run_detection
from detection.store import DetectionStore
from tests.test_detection import Env, call, normal_execution


def _store(env):
    return DetectionStore(env.db)


def test_changing_bucket_width_refuses_to_mix_incomparable_counts(tmp_path):
    env = Env(tmp_path)
    env.run([call("get_customer")])
    cfg = tmp_path / "t.yaml"
    cfg.write_text("call_rate: {bucket_minutes: 30}", encoding="utf-8")
    with pytest.raises(ValueError, match="bucket_minutes changed from 60 to 30"):
        run_detection(env.log, env.db, thresholds_path=cfg)


def test_reset_rebuilds_and_versions_the_baselines(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(5) for e in normal_execution(f"n{i}", i * 60)])
    assert main(["--db", str(env.db), "--reset-baselines", "bucket width change"]) == 0
    s = _store(env)
    try:
        assert s.baseline_version() == "2"
        assert (
            s.bigrams("support-agent-01") == set()
            and s.execution_count("support-agent-01") == 0
        )
        assert s.baseline_audit()[0]["note"] == "reset: bucket width change"
    finally:
        s.close()
    cfg = tmp_path / "t.yaml"
    cfg.write_text("call_rate: {bucket_minutes: 30}", encoding="utf-8")
    assert (
        run_detection(env.log, env.db, thresholds_path=cfg)["events_new"] == 0
    )  # new width accepted


def test_each_run_records_what_it_learned_and_why_it_excluded_the_rest(tmp_path):
    env = Env(tmp_path)
    env.run(
        [e for e in normal_execution("ok", 0)]
        + [call("export_all_customers", t=10, ex="bad")]
    )
    s = _store(env)
    try:
        (row,) = [r for r in s.baseline_audit() if r["note"] == "run"]
        (finding,) = s.findings()
    finally:
        s.close()
    assert (row["events_learned"], row["events_excluded"]) == (3, 1)
    assert (
        row["exclusions"] == {finding["finding_id"]: 1}
        and row["baseline_version"] == "1"
    )
    assert row["bucket_minutes"] == "60"
