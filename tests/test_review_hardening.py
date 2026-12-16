"""Review P2-04 / P2-05 / P2-06: message size limit, keyed evidence digests, tamper-evident logs."""

import hashlib
import io
import json

import pytest

from ingestion.agent_events import (
    EventLog,
    evidence_digest,
    load_agent_events,
    verify_log,
)
from ingestion.mcp_proxy import Observer, _pump
from tests.test_detection import call


def _line(msg):
    return (json.dumps({"jsonrpc": "2.0", **msg}) + "\n").encode()


# -- P2-04 ------------------------------------------------------------------------------


def test_oversize_line_is_relayed_unchanged_and_the_stream_stays_in_sync(tmp_path):
    log = tmp_path / "e.jsonl"
    obs = Observer(EventLog(log), "s", "a")
    big = _line(
        {
            "id": 1,
            "method": "tools/call",
            "params": {"name": "t", "arguments": {"blob": "x" * 5000}},
        }
    )
    small = _line({"id": 2, "method": "tools/call", "params": {"name": "t"}})
    out, sizes = io.BytesIO(), []
    _pump(
        io.BytesIO(big + small),
        out,
        obs.client_line,
        lambda: None,
        observe_first=True,
        max_bytes=1000,
        on_oversize=sizes.append,
    )
    assert out.getvalue() == big + small  # byte for byte
    assert sizes == [len(big)]
    assert list(obs._pending) == [
        (int, 2)
    ]  # the message after the oversize one is still observed


def test_oversize_event_is_logged(tmp_path):
    log = tmp_path / "e.jsonl"
    Observer(EventLog(log), "s", "a").oversize("server", 20_000_000, 16_777_216)
    (e,) = load_agent_events(log)[0]
    assert (
        e["event_type"] == "proxy.message.oversize"
        and e["message"]["bytes"] == 20_000_000
    )


def test_http_request_over_the_limit_is_refused(tmp_path):
    import threading
    import urllib.error
    import urllib.request

    from ingestion.mcp_proxy import serve_http

    log = tmp_path / "e.jsonl"
    proxy = serve_http(
        "http://127.0.0.1:9/mcp",
        Observer(EventLog(log), "s", "a"),
        port=0,
        max_bytes=100,
    )
    threading.Thread(target=proxy.serve_forever, daemon=True).start()
    try:
        body = json.dumps(
            {"jsonrpc": "2.0", "id": 1, "method": "ping", "params": {"x": "y" * 500}}
        ).encode()
        req = urllib.request.Request(
            f"http://127.0.0.1:{proxy.server_address[1]}/mcp",
            data=body,
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with pytest.raises(urllib.error.HTTPError) as exc:
            urllib.request.urlopen(req, timeout=10)
        assert exc.value.code == 413
    finally:
        proxy.shutdown()
    assert load_agent_events(log)[0][0]["event_type"] == "proxy.message.oversize"


# -- P2-05 ------------------------------------------------------------------------------


def test_keyed_digest_resists_guessing(monkeypatch):
    value = {"customer_id": "C001"}
    plain, method = evidence_digest(value)
    guess = hashlib.sha256(
        json.dumps(value, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    assert (
        plain == guess and method == "sha256"
    )  # unkeyed: a dictionary attack finds it
    monkeypatch.setenv("TIP_EVIDENCE_KEY", "s3cret")
    monkeypatch.setenv("TIP_EVIDENCE_KEY_ID", "2026-q4")
    keyed, method = evidence_digest(value)
    assert keyed != guess and method == "hmac-sha256:2026-q4"
    assert (
        evidence_digest(value)[0] == keyed
    )  # stable under one key, so AGT-008 can count records


def test_proxy_records_the_digest_method(tmp_path, monkeypatch):
    monkeypatch.setenv("TIP_EVIDENCE_KEY", "k")
    log = tmp_path / "e.jsonl"
    obs = Observer(EventLog(log), "s", "a")
    obs.client_line(
        _line(
            {
                "id": 1,
                "method": "tools/call",
                "params": {"name": "t", "arguments": {"c": "C001"}},
            }
        )
    )
    obs.server_line(_line({"id": 1, "result": {"content": []}}))
    (e,) = load_agent_events(log)[0]
    assert e["evidence"]["digest"] == "hmac-sha256:k1"


# -- P2-06 ------------------------------------------------------------------------------


def _chained_log(tmp_path, n=3):
    log = tmp_path / "events.jsonl"
    writer = EventLog(log)
    for i in range(n):
        writer.append(call("get_customer", t=i, ex=f"x{i}"))
    return log


def test_intact_log_verifies(tmp_path):
    assert verify_log(_chained_log(tmp_path)) == []


@pytest.mark.parametrize(
    "tamper, needle",
    [
        (
            lambda lines: [
                lines[0],
                lines[1].replace(b"get_customer", b"send_email"),
                lines[2],
            ],
            "line 2",
        ),  # edited
        (lambda lines: [lines[0], lines[2]], "line 2"),  # removed
        (lambda lines: lines[:2], "truncated"),  # tail cut
    ],
)
def test_tampering_is_detected(tmp_path, tamper, needle):
    log = _chained_log(tmp_path)
    lines = log.read_bytes().splitlines(keepends=True)
    log.write_bytes(b"".join(tamper(lines)))
    assert any(needle in p for p in verify_log(log))


def test_keyed_chain_cannot_be_recomputed_without_the_key(tmp_path, monkeypatch):
    monkeypatch.setenv("TIP_LOG_KEY", "chain-key")
    log = _chained_log(tmp_path)
    assert verify_log(log) == []
    monkeypatch.delenv("TIP_LOG_KEY")
    assert verify_log(log)  # an attacker without the key gets a different chain


def test_detection_reports_integrity_problems(tmp_path):
    from detection.run import run_detection

    log = _chained_log(tmp_path)
    log.write_bytes(log.read_bytes().replace(b'"x1"', b'"zz"'))
    s = run_detection(log, tmp_path / "d.db", alerts=False)
    assert s["integrity_problems"] and "line 2" in s["integrity_problems"][0]
