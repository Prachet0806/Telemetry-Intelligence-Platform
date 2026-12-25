"""G3: per-agent keys, the session registry, and indexing split from detection."""

import json
import shutil
import sqlite3
import threading
from collections import Counter
from contextlib import contextmanager
from datetime import datetime, timezone

import pytest

from detection import run as detection_run
from detection.run import run_detection
from ingestion import log_keys
from ingestion.agent_events import EventLog, verify_log
from ingestion.mcp_proxy import Observer
from tests.acceptance.world import cloudtrail
from tests.test_detection import AGENT, call, normal_execution
from tests.test_migrations import _learned

OTHER = "billing-agent-02"
SECRETS = {"k-a": "secret-a", "k-a2": "secret-a2", "k-b": "secret-b"}
DAY = f"{datetime.now(timezone.utc):%Y-%m-%d}.jsonl"


class Env:
    def __init__(self, tmp_path, monkeypatch):
        self.root, self.patch = tmp_path, monkeypatch
        self.log, self.db = tmp_path / "events", str(tmp_path / "tip.db")
        monkeypatch.setattr(log_keys, "REGISTRY_PATH", tmp_path / "log_keys.yaml")
        monkeypatch.setenv("TIP_LOG_KEY", "shared")
        self.verifier(SECRETS)
        self.register({"k-a": (AGENT, "active"), "k-b": (OTHER, "active")})

    def verifier(self, secrets):
        self.patch.setenv("TIP_PREVIOUS_LOG_KEYS", json.dumps(secrets))

    def register(self, keys):
        lines = [f"  {k}: {{agent_id: {a}, status: {s}}}" for k, (a, s) in keys.items()]
        log_keys.REGISTRY_PATH.write_text(
            "schema_version: 1\nkeys:\n" + "\n".join(lines) + "\n", encoding="utf-8"
        )

    @contextmanager
    def proxy_host(self, key_id):
        """A proxy's environment: its own key and no other."""
        with self.patch.context() as m:
            m.setenv("TIP_LOG_KEY_ID", key_id)
            m.setenv("TIP_LOG_KEY", SECRETS[key_id])
            m.delenv("TIP_PREVIOUS_LOG_KEYS")
            yield

    def write(self, key_id, *events):
        with self.proxy_host(key_id):
            return EventLog(self.log).append_many(events)[0]

    def forge(self, key_id, *events):
        """Someone who holds the key and does not use our writer's checks."""
        writer = EventLog(self.log, key=(key_id, SECRETS[key_id]))
        return writer.append_many(events)[0]

    def run(self, **kw):
        return run_detection(self.log, self.db, alerts=False, **kw)

    def sql(self, query):
        conn = sqlite3.connect(self.db)
        try:
            return conn.execute(query).fetchall()
        finally:
            conn.close()

    def sessions(self):
        return self.sql(
            "SELECT agent_id,host_session FROM agent_sessions ORDER BY agent_id,host_session"
        )

    def retire(self, key_id="k-a", agent=AGENT):
        log_keys.retire(key_id, "rotation", self.log, self.db)
        self.register({key_id: (agent, "retired"), "k-b": (OTHER, "active")})

    def boundary(self, key_id="k-a"):
        return log_keys._boundary_path(key_id)


@pytest.fixture
def env(tmp_path, monkeypatch):
    return Env(tmp_path, monkeypatch)


def hosted(h, agent=AGENT, t=0.0, tool="get_customer"):
    return call(tool, agent=agent, host=h, t=t, ex=f"{h}-{t}")


# -- who may prove a session --------------------------------------------------------------


def test_each_agent_proves_its_own_sessions(env):
    env.write("k-a", hosted("HA"))
    env.write("k-b", hosted("HB", OTHER))
    assert env.run()["integrity_problems"] == []
    assert env.sessions() == [(OTHER, "HB"), (AGENT, "HA")]
    assert sorted(f.parent.name for f in env.log.glob("*/*.jsonl")) == ["k-a", "k-b"]
    assert verify_log(env.log) == []


def test_shared_key_is_detected_on_but_proves_nothing(env):
    EventLog(env.log).append(hosted("H1", tool="export_all_customers"))
    s = env.run()
    assert (s["events_new"], s["integrity_problems"]) == (1, [])
    assert "AGT-001" in s["by_rule"] and env.sessions() == []


def test_key_claiming_another_agent_is_quarantined(env):
    env.write("k-b", hosted("HB", OTHER))
    env.forge("k-a", hosted("H1"), hosted("H2", OTHER))
    s = env.run()
    (problem,) = s["integrity_problems"]
    assert problem.startswith(f"k-a/{DAY}") and OTHER in problem
    assert s["events_new"] == 1 and env.sessions() == [(OTHER, "HB")]


def test_writer_refuses_another_agents_or_a_retired_key(env):
    with env.proxy_host("k-a"), pytest.raises(ValueError, match="belongs to"):
        EventLog(env.log).append(hosted("H1", OTHER))
    assert not env.log.exists()
    env.write("k-a", hosted("H1"))
    env.retire()
    with env.proxy_host("k-a"), pytest.raises(ValueError, match="retired"):
        EventLog(env.log).append(hosted("H1"))


def test_proxy_refuses_to_start_with_another_agents_key(env, capsys):
    from ingestion.mcp_proxy import main

    with env.proxy_host("k-a"), pytest.raises(SystemExit):
        main(
            ["--server-id", "s", "--agent-id", OTHER, "--log", str(env.log), "--", "x"]
        )
    assert "belongs to" in capsys.readouterr().err


def test_file_in_an_unknown_keys_folder_is_quarantined(env):
    EventLog(env.log, key=("k-z", "z")).append(hosted("H1"))
    s = env.run()
    assert s["events_new"] == 0 and "k-z" in s["integrity_problems"][0]


def test_no_mapping_without_a_host_session_or_from_imported_spans(env):
    imported = hosted("H1")
    imported["source"]["type"] = "otel"
    env.write("k-a", call("get_customer"), imported)
    env.run()
    assert env.sessions() == []


def test_session_claimed_by_two_agents_is_reported_once_and_kept_for_both(env):
    env.write("k-a", hosted("H1"))
    env.run()
    env.write("k-b", hosted("H1", OTHER))
    (problem,) = env.run()["integrity_problems"]
    assert "H1" in problem and AGENT in problem and OTHER in problem
    assert len(env.sessions()) == 2
    assert env.run()["integrity_problems"] == []


# -- one launch, several proxies ----------------------------------------------------------


def test_proxies_sharing_a_launch_and_a_relaunch(env):
    def proxy(h):
        observer = Observer(EventLog(env.log), "customer-db", AGENT, host_session=h)
        observer.started()
        return observer

    def use(observer, rid):
        request = {
            "id": rid,
            "method": "tools/call",
            "params": {"name": "get_customer"},
        }
        observer.client_line(json.dumps(request).encode())
        observer.server_line(json.dumps({"id": rid, "result": {}}).encode())

    with env.proxy_host("k-a"):
        first, second = proxy("H1"), proxy("H1")
        use(first, 1)
        use(second, 1)
        first = proxy("H1")  # one restarts while the other keeps going
        use(second, 2)
        use(first, 1)
        relaunched = proxy("H2")
        use(relaunched, 1)
        proxy("H2")  # never used
        use(second, 3)  # late, from the first launch
    assert env.run()["events_new"] == 11
    assert env.sessions() == [(AGENT, "H1"), (AGENT, "H2")]
    calls = Counter(
        json.loads(p)["execution"]["host_session"]
        for (p,) in env.sql(
            "SELECT payload FROM agent_verified_events WHERE event_type='agent.tool.invoked'"
        )
    )
    assert calls == {"H1": 5, "H2": 1}
    # Four of the five proxies made calls, so four executions: a start is never one.
    assert env.sql("SELECT COUNT(*) FROM agent_executions") == [(4,)]
    assert env.sql("SELECT SUM(calls) FROM agent_rate_buckets") == [(6,)]


def test_two_agents_writing_at_once_and_a_midday_rotation_lose_nothing(env):
    def agent(agent_id, keys):
        for n in range(40):
            key = keys[n * len(keys) // 40]
            env.forge(key, hosted(f"{agent_id[0]}{n:02d}", agent_id, t=n))

    env.register(
        {"k-a": (AGENT, "active"), "k-a2": (AGENT, "active"), "k-b": (OTHER, "active")}
    )
    threads = [
        threading.Thread(target=agent, args=a)
        for a in ((AGENT, ["k-a", "k-a2"]), (OTHER, ["k-b"]))
    ]
    for thread in threads:
        thread.start()
    for thread in threads:
        thread.join()
    s = env.run()
    assert (s["events_new"], s["integrity_problems"]) == (80, [])
    assert len(env.sessions()) == 80


# -- retired keys -------------------------------------------------------------------------


def test_retired_key_keeps_the_trust_of_what_it_signed(env):
    env.write("k-a", hosted("H1"), hosted("H2"))
    env.run()
    env.retire()
    s = env.run()
    assert (s["integrity_problems"], s["events_new"]) == ([], 0)
    assert env.sessions() == [(AGENT, "H1"), (AGENT, "H2")]


def test_line_added_under_a_retired_key(env):
    env.write("k-a", hosted("H1"))
    env.run()
    env.retire()
    env.forge("k-a", hosted("H9"))
    for _ in range(2):
        (problem,) = env.run()["integrity_problems"]
        assert "1 line(s) after the end" in problem
    assert env.sessions() == [(AGENT, "H1")]


def test_link_changed_under_a_retired_key(env):
    env.write("k-a", hosted("H1"))
    env.retire()
    shutil.rmtree(env.log)
    env.forge("k-a", hosted("H9"))
    s = env.run()
    assert "differs from the retirement record" in s["integrity_problems"][0]
    assert s["events_new"] == 0 and env.sessions() == []


def test_file_not_listed_when_its_key_was_retired(env):
    written = env.write("k-a", hosted("H1"))
    env.retire()
    for suffix in (".jsonl", ".chain", ".lock"):
        source = written.with_suffix(suffix)
        source.rename(source.with_name("2026-01-01" + suffix))
    s = env.run()
    assert "not in the files recorded" in s["integrity_problems"][0]
    assert env.sessions() == []


def test_rebuilt_and_restored_databases_reach_the_same_sessions(env, tmp_path):
    env.write("k-a", hosted("H1"))
    env.run()
    backup = tmp_path / "backup.db"
    with sqlite3.connect(env.db) as source, sqlite3.connect(backup) as copy:
        source.backup(copy)
    source.close()
    copy.close()
    env.write("k-a", hosted("H2"))
    env.run()
    env.retire()
    env.forge("k-a", hosted("H9"))
    env.run()
    expected = env.sessions()
    assert expected == [(AGENT, "H1"), (AGENT, "H2")]
    for db in (tmp_path / "empty.db", backup):
        env.db = str(db)
        env.run()
        assert env.sessions() == expected


def test_moving_a_boundary_back_removes_only_later_sessions(env):
    env.write("k-a", hosted("H1"))
    env.write("k-a", hosted("H2"), hosted("H1", t=5))
    env.write("k-b", hosted("HB", OTHER))
    env.run()
    env.retire()
    data = json.loads(env.boundary().read_text(encoding="utf-8"))
    (chain,) = env.log.glob("k-a/*.chain")
    data["files"][0].update(
        line_count=1, last_link=chain.read_text(encoding="ascii").splitlines()[0]
    )
    env.boundary().write_text(json.dumps(data), encoding="utf-8")
    env.run()
    assert env.sessions() == [(OTHER, "HB"), (AGENT, "H1")]


def test_registry_mistakes_are_refused(env):
    env.write("k-a", hosted("H1"))
    env.register({"k-a": (AGENT, "retired")})
    with pytest.raises(ValueError, match="is missing"):
        env.run()
    for bad in (
        "keys: {}",
        "schema_version: 1\nkeys: {k: {status: active}}",
        "schema_version: 1\nkeys: {k: {agent_id: a, status: legacy}}",
        "schema_version: 1\nkeys: {k: {agent_id: a, status: off}}",
        "schema_version: 1\nkeys: {'../k': {agent_id: a, status: active}}",
        "schema_version: 1\nkeys: {k: {agent_id: a, status: active, secret: x}}",
    ):
        log_keys.REGISTRY_PATH.write_text(bad, encoding="utf-8")
        with pytest.raises(ValueError):
            log_keys.load_log_keys()


def test_missing_secret_is_reported_and_loses_no_session(env):
    env.write("k-a", hosted("H1"))
    env.run()
    env.verifier({"k-b": SECRETS["k-b"]})
    assert any("secret of" in p for p in env.run()["integrity_problems"])
    assert env.sessions() == [(AGENT, "H1")]


def test_shared_key_can_be_retired_too(env):
    log_keys.REGISTRY_PATH.write_text(
        "schema_version: 1\nkeys: {k1: {status: legacy}}\n", encoding="utf-8"
    )
    writer = EventLog(env.log)
    writer.append(call("get_customer"))
    log_keys.retire("k1", "every proxy has its own key", env.log, env.db)
    log_keys.REGISTRY_PATH.write_text(
        "schema_version: 1\nkeys: {k1: {status: retired}}\n", encoding="utf-8"
    )
    assert env.run()["integrity_problems"] == []
    writer.append(call("get_customer", t=1))  # started before the key was retired
    (problem,) = env.run()["integrity_problems"]
    assert "after the end recorded" in problem


# -- proofs and retention -----------------------------------------------------------------


def _age_file(env, file, day="2020-01-01"):
    for suffix in (".jsonl", ".chain", ".lock"):
        file.with_suffix(suffix).rename(file.with_name(day + suffix))


def test_session_outlives_its_log_file_and_its_proof_is_still_checked(env):
    from reporting.db import connect
    from scripts.prune import prune_agent_logs

    _age_file(env, env.write("k-a", hosted("H1"), hosted("H2")))
    env.run()
    conn = connect(env.db)
    assert prune_agent_logs(env.log, "2026-01-01", conn) == 1
    env.retire()  # lists the pruned file, so its sessions stay inside the boundary
    assert env.run()["integrity_problems"] == []
    assert env.sessions() == [(AGENT, "H1"), (AGENT, "H2")]
    conn.execute(
        "UPDATE agent_sessions SET line=replace(line,'H2','H3'),host_session='H3' "
        "WHERE host_session='H2'"
    )
    conn.commit()
    conn.close()
    env.run()
    assert env.sessions() == [(AGENT, "H1")]


def test_retention_keeps_sessions_that_are_still_needed(env):
    from ingestion.cloud_evidence import ingest
    from reporting.db import connect
    from scripts.prune import prune_agent_sessions

    env.write("k-a", hosted("old"), hosted("in-cloud"), hosted("disputed"))
    env.write("k-b", hosted("disputed", OTHER, t=86400))
    env.run()
    ingest(
        [[cloudtrail(h="in-cloud")]],
        db=env.db,
        log=env.root / "cloud",
        source_class="cloudtrail_cwl",
    )
    conn = connect(env.db)
    prune_agent_sessions("2026-12-02T00:00:00+00:00", conn)
    conn.close()
    assert env.sessions() == [
        (OTHER, "disputed"),
        (AGENT, "disputed"),
        (AGENT, "in-cloud"),
    ]


# -- indexing and detection ---------------------------------------------------------------


def _batches():
    normal = [e for n in range(4) for e in normal_execution(f"n{n}", n * 60)]
    return normal, [
        call("export_all_customers", ex="bad", t=600),
        call("list_tickets", "ticketing", t=601),
    ]


def _state(db):
    """Findings and baselines; IDs of findings already depend only on the events."""
    return _learned(db)


@pytest.mark.parametrize("how", ["crash", "index_only"])
def test_interrupted_detection_gives_the_same_result(env, how, monkeypatch):
    control = str(env.root / "control.db")
    for batch in _batches():
        env.write("k-a", *batch)
        run_detection(env.log, control, alerts=False)
        if how == "crash":

            def broken(events, ctx):
                raise RuntimeError("detector failed")

            with monkeypatch.context() as m:
                m.setattr(detection_run, "DETECTORS", [broken])
                with pytest.raises(RuntimeError):
                    env.run()
        else:
            before = (
                env.sql("SELECT COUNT(*) FROM agent_events_processed")
                if (env.root / "tip.db").exists()
                else [(0,)]
            )
            assert env.run(index_only=True)["events_new"] == 0
            assert env.sql("SELECT COUNT(*) FROM agent_events_processed") == before
        assert env.run()["events_new"] == len(batch)
    assert _state(env.db) == _state(control)
    assert env.run()["events_new"] == 0


def test_events_with_equal_times_keep_their_log_order(env, monkeypatch):
    events = [call(f"tool-{n}", ex="x") for n in range(20)]
    env.write("k-a", *events)
    env.run(index_only=True)
    seen = []
    monkeypatch.setattr(
        detection_run, "DETECTORS", [lambda new, ctx: seen.extend(new) or []]
    )
    env.run()
    assert [e["event_id"] for e in seen] == [e["event_id"] for e in events]


def test_retire_command(env, capsys):
    env.write("k-a", hosted("H1"))
    args = ["retire", "k-a", "rotation", "--log", str(env.log), "--db", env.db]
    assert log_keys.main(args) == 0
    (entry,) = json.loads(env.boundary().read_text(encoding="utf-8"))["files"]
    assert (entry["name"], entry["line_count"]) == (DAY, 1)
    assert log_keys.main(args) == 1 and "already exists" in capsys.readouterr().err


def test_retiring_refuses_a_damaged_log(env):
    file = env.write("k-a", hosted("H1"), hosted("H2"))
    file.write_bytes(file.read_bytes().replace(b"H2", b"H3"))
    with pytest.raises(ValueError, match="hash chain"):
        log_keys.retire("k-a", "rotation", env.log, env.db)
    assert not env.boundary().exists()
