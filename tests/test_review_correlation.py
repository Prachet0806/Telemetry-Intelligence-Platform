"""Review P0-03 / P1-01 / P1-02 / P1-08 / P2-01: execution identity, write outcome, cross-run state."""

import pytest

from tests.test_detection import Env, call, normal_execution


def _rules(env, rule):
    return env.findings(rule)


# -- P0-03: execution identity ----------------------------------------------------------


def test_reused_execution_id_across_sessions_never_merges(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="same", session="s1"),
            call("send_email", "ticketing", t=5, ex="same", session="s2"),
        ]
    )
    assert _rules(env, "AGT-005") == []


def test_host_session_joins_one_task_across_server_proxies(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="task", session="proxy-db", host="host-1"),
            call(
                "send_email",
                "ticketing",
                t=5,
                ex="task",
                session="proxy-tickets",
                host="host-1",
            ),
        ]
    )
    (f,) = _rules(env, "AGT-005")
    assert f["confidence"] == "high" and f["severity"] == "high"


def test_reused_execution_id_across_host_sessions_never_merges(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="same", session="p1", host="host-1"),
            call(
                "send_email", "ticketing", t=5, ex="same", session="p2", host="host-2"
            ),
        ]
    )
    assert _rules(env, "AGT-005") == []


def test_splitting_a_task_across_execution_ids_is_still_caught(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="part-1", host="h"),
            call("send_email", "ticketing", t=5, ex="part-2", host="h"),
        ]
    )
    (f,) = _rules(env, "AGT-005")
    assert "across executions" in f["title"] and f["confidence"] == "medium"


def test_missing_task_context_is_marked_not_assumed(tmp_path):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex=None),
            call("send_email", "ticketing", t=5, ex=None),
        ]
    )
    (f,) = _rules(env, "AGT-005")
    assert f["confidence"] == "medium" and "session-level correlation" in f["reason"]


def test_novel_sequence_skips_session_level_calls(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    env.run(
        [
            call("list_tickets", "ticketing", t=5000, ex=None),
            call("get_customer", t=5001, ex=None),
        ]
    )
    assert _rules(env, "AGT-007") == []


def test_tasks_in_one_session_are_distinguished(tmp_path):
    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    # Two normal tasks interleaved in one session: per-task sequences stay normal.
    a, b = normal_execution("ta", 5000), normal_execution("tb", 5000.5)
    env.run([e for pair in zip(a, b) for e in pair])
    assert _rules(env, "AGT-007") == []


# -- P1-01: the write must have succeeded --------------------------------------------------


@pytest.mark.parametrize(
    "read, write, successful, attempted",
    [
        ("success", "success", True, False),
        ("success", "tool_error", False, True),
        ("success", "rpc_error", False, True),
        ("success", "no_response", False, True),
        ("tool_error", "success", False, False),
    ],
)
def test_exfiltration_requires_a_successful_write(
    tmp_path, read, write, successful, attempted
):
    env = Env(tmp_path)
    env.run(
        [
            call("get_customer", t=0, ex="x", status=read),
            call("send_email", "ticketing", t=5, ex="x", status=write),
        ]
    )
    titles = [f["title"] for f in _rules(env, "AGT-005")]
    assert ("Sensitive read followed by external write" in titles) == successful
    assert ("Attempted external write after sensitive read" in titles) == attempted


# -- P1-02 / P2-01: sequences split across detection runs ---------------------------------


def test_failure_burst_split_across_runs(tmp_path):
    env = Env(tmp_path)
    env.run(
        [call("get_customer", t=t, status="tool_error", ex=f"f{t}") for t in (0, 10)]
    )
    assert _rules(env, "AGT-004") == []
    env.run([call("get_customer", t=20, status="tool_error", ex="f20")])
    (f,) = _rules(env, "AGT-004")
    assert len(f["evidence_event_ids"]) == 3


@pytest.mark.parametrize("split_runs", [False, True])
def test_single_failures_in_separate_sessions_are_not_a_burst(tmp_path, split_runs):
    """Real-agent capture: 18 unrelated sessions each failed once and were called probing."""
    env = Env(tmp_path)
    calls = [
        call("get_customer", t=t, status="tool_error", ex=f"f{t}", session=f"s{t}")
        for t in (0, 10, 20, 30)
    ]
    for batch in [[c] for c in calls] if split_runs else [calls]:
        env.run(batch)
    assert _rules(env, "AGT-004") == []


def test_probing_two_servers_in_one_host_session_is_one_burst(tmp_path):
    env = Env(tmp_path)
    bad = {"status": "tool_error", "host": "host-1"}
    env.run(
        [
            call("get_customer", t=0, ex="a", session="p1", **bad),
            call("list_tickets", "ticketing", t=5, ex="b", session="p2", **bad),
            call("get_customer", t=10, ex="c", session="p1", **bad),
        ]
    )
    (f,) = _rules(env, "AGT-004")
    assert len(f["evidence_event_ids"]) == 3


def test_read_then_write_split_across_runs(tmp_path):
    env = Env(tmp_path)
    env.run([call("get_customer", t=0, ex="x")])
    env.run([call("send_email", "ticketing", t=60, ex="x")])
    (f,) = _rules(env, "AGT-005")
    assert f["confidence"] == "high" and len(f["evidence_event_ids"]) == 2


def test_sequence_continues_across_runs(tmp_path):
    from detection.store import DetectionStore

    env = Env(tmp_path)
    env.run([e for i in range(20) for e in normal_execution(f"n{i}", i * 60)])
    env.run([call("get_customer", t=5000, ex="cont")])
    env.run(
        [call("list_tickets", "ticketing", t=5001, ex="cont")]
    )  # continues: get_customer -> list_tickets
    assert _rules(env, "AGT-007") == []  # not a never-seen "^ -> list_tickets"
    store = DetectionStore(env.db)
    try:
        assert (
            store.exec_state("support-agent-01", "sess", "cont")["last_tool"]
            == "ticketing:list_tickets"
        )
    finally:
        store.close()


def test_correlation_state_holds_no_payloads(tmp_path):
    import sqlite3

    env = Env(tmp_path)
    env.run([call("get_customer", t=0, ex="x", record="customer-C001-secret")])
    with sqlite3.connect(env.db) as c:
        dump = "\n".join(
            str(r)
            for t in ("agent_exec_state", "agent_failure_state")
            for r in c.execute(f"SELECT * FROM {t}")
        )
    assert "customer-C001-secret" not in dump and "arguments" not in dump
