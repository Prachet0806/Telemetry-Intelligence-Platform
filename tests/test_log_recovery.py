"""G1: a crash while writing a log is recovered; damage and missing files are contained."""

import json
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

import ingestion.agent_events as agent_events
from detection.run import main, run_detection
from ingestion.agent_events import EventLog, load_agent_events, torn_tails, verify_log
from tests.test_detection import call

LINK = 65


def _append(path, *names):
    EventLog(path).append_many([call(n, ex=n, t=i) for i, n in enumerate(names)])


def _count(db, table):
    with sqlite3.connect(db) as c:
        return c.execute(f"SELECT COUNT(*) FROM {table}").fetchone()[0]


def _alerts(db):
    with sqlite3.connect(db) as c:
        return [
            (key, json.loads(brief)["Severity"])
            for key, brief in c.execute(
                "SELECT run_id,brief_json FROM alert_outbox WHERE run_id LIKE 'INTEGRITY-%'"
            )
        ]


def _tools(path):
    return [e["resource"]["tool_name"] for e in load_agent_events(path)[0]]


@pytest.fixture(autouse=True)
def no_delivery(monkeypatch):
    monkeypatch.setattr(
        "reporting.alert_outbox._load_alert_config",
        lambda: {
            "enabled": True,
            "webhook_url": "https://hooks.example/x",
            "min_severity": "High",
        },
    )
    monkeypatch.setattr(
        "reporting.alert_outbox.send_severity_alert", lambda *a, **k: True
    )


@pytest.mark.parametrize("crash", ["mid_line", "between", "mid_link", "first_append"])
@pytest.mark.parametrize("reader_first", [False, True])
def test_interrupted_append_is_set_aside(tmp_path, crash, reader_first):
    log, db = tmp_path / "events.jsonl", tmp_path / "d.db"
    chain = log.with_suffix(".chain")
    before = [] if crash == "first_append" else ["a", "b"]
    if before:
        _append(log, *before)
        run_detection(log, db)
    data_size, chain_size = (len(before) and p.stat().st_size for p in (log, chain))
    _append(log, "lost1", "lost2")
    data, links = log.read_bytes(), chain.read_bytes()
    log.write_bytes(data[:-20] if crash == "mid_line" else data)
    chain.write_bytes(links[: chain_size + (30 if crash == "mid_link" else 0)])
    remnant = log.read_bytes()[data_size:]

    if reader_first:
        assert run_detection(log, db)["integrity_problems"] == []
    _append(log, "after")

    assert verify_log(log) == []
    assert _tools(log) == before + ["after"]
    (torn,) = torn_tails(log)
    assert torn.read_bytes() == remnant
    s = run_detection(log, db)
    assert s["integrity_problems"] == [] and s["torn_tails"] == [torn.name]
    assert _alerts(db) == [] and _count(db, "agent_integrity_incidents") == 0


def test_linked_lines_after_the_checkpoint_survive_recovery(tmp_path):
    log, db = tmp_path / "events.jsonl", tmp_path / "d.db"
    _append(log, "a")
    run_detection(log, db)
    _append(log, "b", "c")
    with log.open("ab") as f:
        f.write(b'{"half')
    assert run_detection(log, db)["events_new"] == 2
    assert _tools(log) == ["a", "b", "c"]
    assert _count(db, "agent_verified_events") == 3


def test_interrupted_writer_leaves_data_before_links(tmp_path, monkeypatch):
    """The order the recovery relies on, checked through the writer itself."""
    log = tmp_path / "events.jsonl"
    _append(log, "a")
    real = agent_events._append_durably

    def die_before_links(path, chunks):
        if path.suffix == ".chain":
            raise KeyboardInterrupt
        real(path, chunks)

    monkeypatch.setattr(agent_events, "_append_durably", die_before_links)
    with pytest.raises(KeyboardInterrupt):
        _append(log, "lost")
    monkeypatch.undo()
    assert len(log.read_bytes().splitlines()) == 2
    _append(log, "after")
    assert _tools(log) == ["a", "after"] and verify_log(log) == []


def test_extra_links_and_edited_lines_are_never_recovered(tmp_path):
    for name, damage in {
        "cut": lambda log: log.write_bytes(log.read_bytes().splitlines(True)[0]),
        "emptied": lambda log: log.write_bytes(b""),
        "edited": lambda log: log.write_bytes(
            log.read_bytes().replace(b'"b"', b'"z"') + b'{"half'
        ),
    }.items():
        log = tmp_path / name / "events.jsonl"
        _append(log, "a", "b")
        damage(log)
        damaged = log.read_bytes()
        s = run_detection(log, tmp_path / f"{name}.db")
        assert len(s["integrity_problems"]) == 1, name
        assert log.read_bytes() == damaged and torn_tails(log) == [], name


def test_history_cut_below_the_checkpoint_stays_an_incident(tmp_path):
    log, db = tmp_path / "events.jsonl", tmp_path / "d.db"
    _append(log, "a", "b", "c")
    run_detection(log, db)
    with sqlite3.connect(db) as c:
        before = c.execute("SELECT * FROM agent_log_checkpoints").fetchall()
    log.write_bytes(b"".join(log.read_bytes().splitlines(True)[:1]))
    chain = log.with_suffix(".chain")
    chain.write_bytes(chain.read_bytes()[:LINK])

    for extra in (
        [],
        ["d"],
        ["e", "f"],
    ):  # below, still below, then past the checkpoint
        if extra:
            _append(log, *extra)
        assert main(["--log", str(log), "--db", str(db)]) == 1
    with sqlite3.connect(db) as c:
        assert c.execute("SELECT * FROM agent_log_checkpoints").fetchall() == before
    assert _count(db, "agent_integrity_incidents") == 1
    ((key, severity),) = _alerts(db)
    assert severity == "High" and key.startswith("INTEGRITY-")


def test_one_damaged_file_does_not_stop_the_others(tmp_path):
    folder, db = tmp_path / "events", tmp_path / "d.db"
    _append(folder / "2026-12-01.jsonl", "a", "b")
    _append(folder / "2026-12-02.jsonl", "export_all_customers")
    bad = folder / "2026-12-01.jsonl"
    bad.write_bytes(bad.read_bytes().replace(b'"b"', b'"z"'))
    s = run_detection(folder, db)
    assert s["events_new"] == 1 and len(s["integrity_problems"]) == 1
    assert _count(db, "agent_verified_events") == 1  # nothing from the damaged file


def test_deleted_file_is_reported_until_acknowledged_and_idle_days_are_not(tmp_path):
    folder, db = tmp_path / "events", tmp_path / "d.db"
    today = datetime.now(timezone.utc).date()
    days = [
        folder / f"{today - timedelta(days=n)}.jsonl" for n in (9, 5)
    ]  # gaps are idle
    for day in days:
        _append(day, day.stem)
    args = ["--log", str(folder), "--db", str(db)]
    assert main(args) == 0
    days[0].unlink()
    days[0].with_suffix(".chain").unlink()
    assert main(args) == main(args) == 1
    assert len(_alerts(db)) == 1
    name = days[0].name
    assert main([*args, "--acknowledge-missing", days[1].name, "x"]) == 1  # still there
    assert main([*args, "--acknowledge-missing", name, "restored an old backup"]) == 0
    assert main(args) == 0

    _append(
        days[0], "back"
    )  # an acknowledgement covers one disappearance, not the next
    assert main(args) == 0
    days[0].unlink()
    assert main(args) == 1
