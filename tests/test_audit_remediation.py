"""Regression coverage for cross-component audit findings."""

import io
import json
import sqlite3
import threading
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import numpy as np
import pandas as pd
import pytest

from detection.blueprints import load_tool_classes
from detection.run import main as detect_main, run_detection
from detection.store import DetectionStore, event_page
from ingestion.agent_events import EventLog, load_agent_events, verify_log
from ingestion.mcp_proxy import Observer, main as proxy_main, serve_http
from tests.test_detection import Env, call
from tests.test_incidents import _alert_config


def test_evidence_cap_cannot_teach_suspicious_calls(tmp_path):
    env = Env(tmp_path)
    failures = [call("get_customer", status="tool_error", t=i / 20) for i in range(500)]
    env.run(failures)
    (finding,) = env.findings("AGT-004")
    assert len(finding["evidence_event_ids"]) == 200
    with sqlite3.connect(env.db) as conn:
        assert conn.execute(
            "SELECT evaluated_count FROM agent_finding_evidence_counts"
        ).fetchone() == (500,)
    store = DetectionStore(env.db)
    try:
        assert store.baseline_audit()[0]["events_excluded"] == 500
        assert store.baseline_audit()[0]["events_learned"] == 0
    finally:
        store.close()


def test_bulk_result_count_and_search_classification(tmp_path):
    env = Env(tmp_path)
    for day in (0, 1, 2):
        env.run([call("get_customer", t=day * 86400, ex=str(day))])

    for tool in ("export_all_customers", "search_customers"):
        obs = Observer(
            EventLog(env.log),
            "customer-db",
            "support-agent-01",
            clock=lambda: "2026-12-04T09:00:00+00:00",
        )
        obs.client_line(
            json.dumps(
                {
                    "id": 1,
                    "method": "tools/call",
                    "params": {"name": tool, "_meta": {"executionId": "review"}},
                }
            ).encode()
        )
        obs.server_line(
            json.dumps(
                {
                    "id": 1,
                    "result": {
                        "content": [
                            {
                                "type": "text",
                                "text": json.dumps([{"name": "private"}] * 50),
                            }
                        ]
                    },
                }
            ).encode()
        )

    events = load_agent_events(env.log)[0]
    assert [e["evidence"]["returned_records"] for e in events[-2:]] == [50, 50]
    assert "private" not in env.log.read_text()
    # Search on its own is classified for read/write correlation.
    separate = Env(tmp_path / "search")
    separate.run([call("search_customers"), call("send_email", "ticketing", t=1)])
    assert separate.findings("AGT-005")

    env.run([])
    (finding,) = env.findings("AGT-008")
    assert "100 returned records" in finding["reason"]


@pytest.mark.parametrize(
    "value", ["sensitive_read", "[unknown]", "null", "[bulk_sensitive_read]"]
)
def test_malformed_classes_fail(tmp_path, value):
    config = tmp_path / "classes.yaml"
    config.write_text(f"tool_classes:\n  crm:\n    search: {value}\n")
    with pytest.raises(ValueError, match="search"):
        load_tool_classes(config)
    with pytest.raises(ValueError, match="search"):
        run_detection(
            tmp_path / "events.jsonl", tmp_path / "db", tool_classes_path=config
        )


def test_outbox_recovers_without_new_findings(tmp_path, monkeypatch):
    from reporting.alert_outbox import enqueue_alert

    _alert_config(monkeypatch, "Moderate")
    delivered = []
    attempts = {}

    def send(brief, idempotency_key):
        attempts[idempotency_key] = attempts.get(idempotency_key, 0) + 1
        if attempts[idempotency_key] > 1:
            delivered.append(idempotency_key)
            return True
        return False

    monkeypatch.setattr("reporting.alert_outbox.send_severity_alert", send)
    env = Env(tmp_path)
    env.run([call("export_all_customers")])
    enqueue_alert("already-queued-before-restart", {"Severity": "High"}, env.db)
    assert env.run([])["alerts_queued"] == 0
    assert len(delivered) == 1
    env.run([])
    assert "already-queued-before-restart" in delivered


def test_outbox_gives_up_by_age_and_claim_is_exclusive(tmp_path, monkeypatch):
    from reporting.alert_outbox import dispatch_pending, enqueue_alert

    _alert_config(monkeypatch, "Moderate")
    db = tmp_path / "outbox.db"
    enqueue_alert("one", {"Severity": "High"}, db)
    entered, release = threading.Event(), threading.Event()
    attempts = []

    def failing_send(*args, **kwargs):
        attempts.append(kwargs["idempotency_key"])
        entered.set()
        assert release.wait(5)
        return False

    monkeypatch.setattr("reporting.alert_outbox.send_severity_alert", failing_send)
    with ThreadPoolExecutor(1) as pool:
        future = pool.submit(dispatch_pending, db)
        try:
            assert entered.wait(5)
            assert dispatch_pending(db)["failed"] == 0
        finally:
            release.set()
        assert future.result()["failed"] == 1
    for _ in range(8):
        dispatch_pending(db)
    assert attempts == ["one"] * 9  # a short outage never uses up the retries
    state = "SELECT status, attempts FROM alert_outbox"
    with sqlite3.connect(db) as conn:
        assert conn.execute(state).fetchone() == ("failed", 9)
        conn.execute("UPDATE alert_outbox SET created_at = '2026-01-01T00:00:00+00:00'")
    dispatch_pending(db)
    assert len(attempts) == 9
    with sqlite3.connect(db) as conn:
        assert conn.execute(state).fetchone() == ("exhausted", 9)


def test_one_undeliverable_alert_does_not_block_the_others(tmp_path, monkeypatch):
    from reporting.alert_outbox import dispatch_pending, enqueue_alert

    _alert_config(monkeypatch, "Moderate")
    db, tried = tmp_path / "outbox.db", []

    def send(brief, idempotency_key):
        tried.append(idempotency_key)
        return idempotency_key != "bad"

    monkeypatch.setattr("reporting.alert_outbox.send_severity_alert", send)
    for key in ("bad", "b", "c"):
        enqueue_alert(key, {"Severity": "High"}, db)
    assert dispatch_pending(db) == {"sent": 2, "failed": 1, "skipped": 0}
    assert tried == ["bad", "b", "c"]


def test_failed_integrity_leaves_event_available_for_recovery(tmp_path):
    env = Env(tmp_path)
    event = call("export_all_customers")
    EventLog(env.log).append(event)
    original = env.log.read_bytes()
    env.log.write_bytes(original.replace(b"export_all_customers", b"get_customer"))
    assert detect_main(["--log", str(env.log), "--db", str(env.db)]) == 1
    with sqlite3.connect(env.db) as conn:
        assert conn.execute(
            "SELECT count(*) FROM agent_integrity_incidents"
        ).fetchone() == (1,)
        assert conn.execute(
            "SELECT count(*) FROM agent_events_processed"
        ).fetchone() == (0,)
    env.log.write_bytes(original)
    assert env.run([])["events_new"] == 1
    assert env.findings("AGT-001")
    page = event_page(
        env.log,
        db=env.db,
        start="2026-12-01",
        end="2026-12-02",
        agent=event["actor"]["id"],
        size=1,
    )
    assert [e["event_id"] for e in page] == [event["event_id"]]


def test_production_requires_key_configuration_and_supports_old_log_keys(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(ValueError, match="TIP_LOG_KEY"):
        run_detection(tmp_path / "missing.jsonl", tmp_path / "db")
    for name, value in {
        "TIP_LOG_KEY": "old-test-key",
        "TIP_LOG_KEY_ID": "old",
        "TIP_EVIDENCE_KEY": "evidence-test-key",
        "TIP_EVIDENCE_KEY_ID": "evidence",
    }.items():
        monkeypatch.setenv(name, value)
    log = tmp_path / "old.jsonl"
    observer = Observer(EventLog(log), "customer-db", "support-agent-01")
    observer.client_line(
        b'{"id":1,"method":"tools/call","params":{"name":"get_customer"}}'
    )
    observer.server_line(b'{"id":1,"result":{}}')
    monkeypatch.setenv("TIP_LOG_KEY", "new-test-key")
    monkeypatch.setenv("TIP_LOG_KEY_ID", "new")
    monkeypatch.setenv("TIP_PREVIOUS_LOG_KEYS", '{"old":"old-test-key"}')
    assert verify_log(log) == []
    assert run_detection(log, tmp_path / "new.db", alerts=False)["events_new"] == 1


@pytest.mark.parametrize("limit", ["0", "-1", "1000000000"])
def test_invalid_message_size_is_rejected_at_startup(tmp_path, limit):
    with pytest.raises(SystemExit) as exc:
        proxy_main(
            [
                "--server-id",
                "s",
                "--agent-id",
                "a",
                "--log",
                str(tmp_path / "log"),
                "--max-message-bytes",
                limit,
                "--",
                "unused",
            ]
        )
    assert exc.value.code == 2


def test_http_requires_loopback_and_production_remote_tls(tmp_path, monkeypatch):
    observer = Observer(EventLog(tmp_path / "events.jsonl"), "s", "a")
    with pytest.raises(ValueError, match="loopback"):
        serve_http("http://127.0.0.1:9", observer, host="0.0.0.0", port=0)
    monkeypatch.setenv("APP_ENV", "production")
    with pytest.raises(ValueError, match="HTTPS"):
        serve_http("http://example.test", observer, port=0)


def test_bounded_pending_calls_and_timeout(tmp_path, monkeypatch):
    log = EventLog(tmp_path / "timeout.jsonl")
    obs = Observer(log, "s", "a", pending_limit=8, timeout_seconds=10)
    tick = 100
    monkeypatch.setattr("ingestion.mcp_proxy.time.perf_counter", lambda: tick)
    # tools/list has no call event and exercises the same bounded map.
    for i in range(10_000):
        obs.client_line(json.dumps({"id": i, "method": "tools/list"}).encode())
    assert len(obs._pending) == 8
    tick += 11
    obs.expire()
    obs.client_line(b'{"id":1,"method":"tools/call","params":{"name":"slow"}}')
    tick += 11
    obs.expire()
    assert not obs._pending
    assert load_agent_events(log.path)[0][0]["outcome"]["status"] == "timeout"


def test_concurrent_http_sessions_and_explicit_chunked_rejection(tmp_path):
    log = EventLog(tmp_path / "http.jsonl")
    barrier = threading.Barrier(2)

    class Upstream(BaseHTTPRequestHandler):
        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            if msg["method"] == "initialize":
                self.send_header("Mcp-Session-Id", msg["params"]["clientInfo"]["name"])
            else:
                barrier.wait(5)
            self.end_headers()
            result = (
                {"blob": "x" * 3000}
                if self.headers.get("Mcp-Session-Id") == "second"
                else {}
            )
            self.wfile.write(json.dumps({"id": msg["id"], "result": result}).encode())

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    proxy = serve_http(
        f"http://127.0.0.1:{upstream.server_address[1]}",
        Observer(log, "s", "a", host_session="launch-7"),
        port=0,
        max_bytes=512,
    )
    for server in (upstream, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    port = proxy.server_address[1]

    def post(method, params, token=None):
        headers = {"Content-Type": "application/json"}
        if token:
            headers["Mcp-Session-Id"] = token
        req = urllib.request.Request(
            f"http://127.0.0.1:{port}",
            method="POST",
            data=json.dumps({"id": 1, "method": method, "params": params}).encode(),
            headers=headers,
        )
        with urllib.request.urlopen(req, timeout=5) as rsp:
            return rsp.headers.get("Mcp-Session-Id"), rsp.read()

    try:
        for token in ("first", "second"):
            assert post("initialize", {"clientInfo": {"name": token}})[0] == token
        with ThreadPoolExecutor(2) as pool:
            a = pool.submit(post, "tools/call", {"name": "lookup_first"}, "first")
            b = pool.submit(post, "tools/call", {"name": "lookup_second"}, "second")
            assert len(a.result()[1]) < len(b.result()[1])
        conn = HTTPConnection("127.0.0.1", port, timeout=5)
        try:
            conn.request("POST", "/", body=iter([b"{}"]), encode_chunked=True)
            assert conn.getresponse().status == 501
        finally:
            conn.close()
    finally:
        for server in (proxy, upstream):
            server.shutdown()
            server.server_close()

    calls = {
        e["actor"]["client_name"]: e
        for e in load_agent_events(log.path)[0]
        if e["event_type"] == "agent.tool.invoked"
    }
    assert {c["execution"]["host_session"] for c in calls.values()} == {"launch-7"}
    assert calls["first"]["resource"]["tool_name"] == "lookup_first"
    assert calls["first"]["outcome"]["status"] == "success"
    assert calls["second"]["resource"]["tool_name"] == "lookup_second"
    assert calls["second"]["outcome"]["status"] == "unobserved"
    assert (
        calls["first"]["execution"]["session_id"]
        != calls["second"]["execution"]["session_id"]
    )


def test_drift_reports_schema_even_with_few_rows(tmp_path):
    from ml.drift import check_drift, save_reference

    path = tmp_path / "stats.json"
    ref = save_reference(
        pd.DataFrame({"missing": np.arange(3000)}), reference_path=path
    )
    assert len(ref["samples"]) == 2000 and ref["samples"][-1] == [2999.0]
    result = check_drift(pd.DataFrame({"unexpected": [1]}), reference_path=path)
    assert result["drift"] and result["schema_drift"]
    assert result["missing_features"] == ["missing"]
    assert result["unexpected_features"] == ["unexpected"]


def test_production_jwks_rejects_insecure_discovery_metadata(monkeypatch):
    from api.main import _jwks_client

    class Discovery:
        def open(self, *args, **kwargs):
            return io.BytesIO(
                b'{"issuer":"https://issuer.test","jwks_uri":"http://issuer.test/keys"}'
            )

    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setattr(urllib.request, "build_opener", lambda *args: Discovery())
    _jwks_client.cache_clear()
    with pytest.raises(RuntimeError, match="JWKS URL"):
        _jwks_client("https://issuer.test")


def test_incremental_cloudwatch_overlap_retains_published_snapshot(
    tmp_path, monkeypatch
):
    from ingestion import source_router
    from scripts import run_pipeline
    from tests.conftest import make_valid_event

    rows = [
        make_valid_event(event_id=f"event-{i}", timestamp=f"2026-08-20T12:{i:02}:00Z")
        for i in range(40)
    ]
    fetched = []

    def overlap(config):
        fetched.append(config)
        return source_router.NormalizedCloudWatchBatch(
            rows, raw_count=len(rows), max_time=rows[-1]["timestamp"]
        )

    monkeypatch.setattr(source_router, "_fetch_and_normalize", overlap)
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("GOOGLE_API_KEY", "")
    args = ["--output-dir", str(tmp_path), "--skip-alerts"]
    assert run_pipeline.main(args) == 0
    latest = (tmp_path / "latest.json").read_bytes()
    assert run_pipeline.main(args) == 0
    assert (tmp_path / "latest.json").read_bytes() == latest
    assert len(fetched) == 2
    assert len(list((tmp_path / "runs").iterdir())) == 1


def test_late_finding_outside_window_opens_separate_incident(tmp_path):
    from detection.incidents import list_incidents

    env = Env(tmp_path)
    env.run([call("export_all_customers", ex="today", t=86400)])
    env.run([call("export_all_customers", ex="backfill", t=0)])
    assert len(list_incidents(env.db)) == 2


def test_paired_log_truncation_cannot_replace_trusted_prefix(tmp_path):
    env = Env(tmp_path)
    env.run([call("get_customer", ex=str(i), t=i) for i in range(3)])
    for path in (env.log, env.log.with_suffix(".chain")):
        path.write_bytes(b"".join(path.read_bytes().splitlines(keepends=True)[:2]))
    assert run_detection(env.log, env.db)["integrity_problems"]


def test_model_selection_returns_fitted_and_array_targets_work():
    from sklearn.linear_model import LogisticRegression

    from ml import model_selection
    from ml.supervised import train_supervised_model

    X = pd.DataFrame({"x": np.tile([0, 1], 50)})
    y = X["x"].to_numpy()
    timestamps = pd.date_range("2026-01-01", periods=len(X), freq="min", tz="UTC")
    from unittest.mock import patch

    with patch.object(
        model_selection, "_candidates", return_value={"test": LogisticRegression()}
    ):
        name, fitted, _ = model_selection.select_best_model(
            X, y, time_values=timestamps
        )
    assert name == "test"
    assert fitted.predict(X.to_numpy()[:2]).tolist() == [0, 1]
    model, _, split = train_supervised_model(X, y, time_values=timestamps)
    assert (
        model is not None and split["y_test"].index.min() > split["X_train"].index.max()
    )


def test_impact_cap_applies_across_sensitivity_range():
    from decision.impact_estimator import estimate_impact_detailed
    from tests.conftest import make_ctx

    impact = estimate_impact_detailed(
        make_ctx(total_events=1_000_000, high_risk_percentage=20), "Low"
    )
    assert 0 <= impact["low"] <= impact["point"] <= impact["high"] <= 250_000
    assert impact["high"] == 250_000


def test_malformed_only_cloudwatch_advances_checkpoint_without_publishing(
    tmp_path, monkeypatch
):
    from ingestion import source_router
    from reporting.history_store import get_watermark
    from scripts import run_pipeline

    malformed_time = "2026-08-20T12:00:00+00:00"
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setattr(
        source_router,
        "_fetch_and_normalize",
        lambda cfg: source_router.NormalizedCloudWatchBatch(
            [],
            raw_count=0,
            messages=1,
            malformed=["stream/message-1"],
            max_time=malformed_time,
        ),
    )
    for _ in range(2):
        assert run_pipeline.main(["--output-dir", str(tmp_path), "--skip-alerts"]) == 0
    assert get_watermark("cloudwatch") == malformed_time
    assert not (tmp_path / "latest.json").exists()
    with sqlite3.connect(tmp_path / "history.db") as conn:
        assert conn.execute(
            "SELECT event_id, reason FROM source_rejects"
        ).fetchall() == [("stream/message-1", "malformed_cloudwatch_message")]


def test_incident_confidence_and_escalation_with_pending_delivery(
    tmp_path, monkeypatch
):
    _alert_config(monkeypatch, "Moderate")
    attempts = []

    def send(brief, idempotency_key):
        attempts.append((brief, idempotency_key))
        return len(attempts) > 1

    monkeypatch.setattr("reporting.alert_outbox.send_severity_alert", send)
    env = Env(tmp_path)
    env.run([call("get_customer", status="tool_error", t=t) for t in (0, 1, 2)])
    env.run(
        [
            call("get_customer", ex="read", t=10),
            call("send_email", "ticketing", ex="write", t=11),
        ]
    )
    assert [key.rsplit("-", 1)[1] for _, key in attempts] == [
        "medium",
        "medium",
        "high",
    ]
    assert attempts[-1][0]["Confidence Level"] == "Medium"


def test_old_closed_shard_can_skip_to_checkpoint_and_full_verify(tmp_path, monkeypatch):
    log = tmp_path / "events"
    day = log / "2025-12-01.jsonl"
    EventLog(day).append(call("get_customer"))
    db = tmp_path / "db"
    assert run_detection(log, db, alerts=False)["events_new"] == 1
    import detection.run as runner

    original = runner.verified_lines
    scans = []

    def counted(*args, **kwargs):
        scans.append(args[0])
        return original(*args, **kwargs)

    monkeypatch.setattr(runner, "verified_lines", counted)
    assert run_detection(log, db, alerts=False)["events_total"] == 1
    assert scans == []
    assert run_detection(log, db, alerts=False, full_verify=True)["events_total"] == 1
    assert scans == [day]


def test_dashboard_renders_verified_incident_and_filtered_activity(
    tmp_path, monkeypatch
):
    from pathlib import Path
    from streamlit.testing.v1 import AppTest
    from tests.test_detection import T0

    env = Env(tmp_path)
    env.run([call("get_customer"), call("export_all_customers", t=1, ex="another")])
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(env.log))
    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(env.db))
    script = (
        Path(__file__).resolve().parents[1]
        / "dashboard"
        / "pages"
        / "6_Agent_Activity.py"
    )
    app = AppTest.from_file(str(script), default_timeout=20)
    app.session_state["role"] = "admin"
    app.session_state["username"] = "local-admin"
    app.run()
    assert not app.exception
    day = T0.date()
    app.date_input[0].set_value((day, day)).run()
    assert not app.exception
    assert {metric.label: metric.value for metric in app.metric}["Tool calls"] == "2"


@pytest.mark.parametrize(
    "body",
    [
        "tool_classes: []",
        "tool_classes:\n  '': {}",
        "tool_classes:\n  crm: []",
        "tool_classes:\n  crm:\n    '': [sensitive_read]",
        "tool_classes:\n  crm:\n    read: []\n    read: [sensitive_read]",
    ],
)
def test_invalid_tool_class_structure(tmp_path, body):
    path = tmp_path / "classes.yaml"
    path.write_text(body)
    with pytest.raises(ValueError, match="classes.yaml"):
        load_tool_classes(path)


def test_bundled_classes_refer_to_actual_demo_tools(monkeypatch):
    from pathlib import Path

    import importlib

    demo = Path(__file__).resolve().parents[1] / "demo" / "mcp_servers"
    monkeypatch.syspath_prepend(str(demo))
    catalog = {
        server: {tool.name for tool in importlib.import_module(module).TOOLS}
        for server, module in (
            ("customer-db", "customer_db"),
            ("ticketing", "ticketing"),
        )
    }
    for server, tool in load_tool_classes():
        assert tool in catalog[server]


def test_production_rejects_mismatched_evidence_key_and_refuses_mixed_log_keys(
    tmp_path, monkeypatch
):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("TIP_LOG_KEY", "log-key-for-test")
    monkeypatch.setenv("TIP_LOG_KEY_ID", "log1")
    monkeypatch.setenv("TIP_EVIDENCE_KEY", "evidence-key-for-test")
    monkeypatch.setenv("TIP_EVIDENCE_KEY_ID", "evidence1")
    log = EventLog(tmp_path / "events.jsonl")
    obs = Observer(log, "s", "a")
    obs.client_line(b'{"id":1,"method":"tools/call","params":{"name":"lookup"}}')
    obs.server_line(b'{"id":1,"result":{}}')
    monkeypatch.setenv("TIP_EVIDENCE_KEY_ID", "evidence2")
    assert (
        "unapproved evidence key ID"
        in run_detection(log.path, tmp_path / "db")["integrity_problems"][0]
    )
    monkeypatch.setenv("TIP_LOG_KEY_ID", "log2")
    monkeypatch.setenv("TIP_LOG_KEY", "another-log-key-for-test")
    with pytest.raises(ValueError, match="different key"):
        log.append(call("get_customer"))


def test_http_transport_session_lifecycle_and_bounded_sse(tmp_path):
    log = EventLog(tmp_path / "http.jsonl")
    output = b"data: " + b"x" * 2000 + b"\n\n"

    class Upstream(BaseHTTPRequestHandler):
        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            if msg["method"] == "initialize":
                self.send_header("Mcp-Session-Id", "session")
                self.end_headers()
                self.wfile.write(b'{"id":1,"result":{}}')
            else:
                self.send_header("Content-Type", "text/event-stream")
                self.end_headers()
                self.wfile.write(output)

        def do_DELETE(self):
            self.send_response(204)
            self.end_headers()

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    proxy = serve_http(
        f"http://127.0.0.1:{upstream.server_address[1]}",
        Observer(log, "s", "a"),
        port=0,
        max_bytes=512,
    )
    for server in (upstream, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()

    def relay(method, headers=(), body=None):
        conn = HTTPConnection("127.0.0.1", proxy.server_address[1], timeout=5)
        try:
            conn.putrequest(method, "/")
            for name, val in headers:
                conn.putheader(name, val)
            if body:
                conn.putheader("Content-Length", str(len(body)))
            conn.endheaders(body)
            rsp = conn.getresponse()
            return rsp.status, rsp.read()
        finally:
            conn.close()

    session = [("Mcp-Session-Id", "session")]
    try:
        assert relay("POST", [("Origin", "https://browser.test")])[0] == 403
        assert (
            relay("POST", [("Mcp-Session-Id", "one"), ("Mcp-Session-Id", "two")])[0]
            == 400
        )
        assert relay("POST")[0] == 411
        assert relay("POST", [("Content-Length", "-1")])[0] == 400
        assert relay("POST", body=b'{"id":1,"method":"initialize"}')[0] == 200
        assert relay("POST", session, b'{"id":1,"method":"initialize"}')[0] == 400
        assert relay(
            "POST",
            session,
            b'{"id":1,"method":"tools/call","params":{"name":"lookup"}}',
        ) == (200, output)
        assert relay("DELETE", session)[0] == 204
        assert relay("GET", session)[0] == 404
    finally:
        for server in (proxy, upstream):
            server.shutdown()
            server.server_close()

    oversize, called = load_agent_events(log.path)[0]
    assert oversize["message"]["direction"] == "server"
    assert called["outcome"]["status"] == "unobserved"


def test_idle_http_session_is_removed_and_pending_call_recorded(tmp_path, monkeypatch):
    from ingestion.mcp_proxy import _HTTPSessions

    log = EventLog(tmp_path / "idle.jsonl")
    registry = _HTTPSessions(Observer(log, "s", "a"))
    instant = 50
    monkeypatch.setattr("ingestion.mcp_proxy.time.monotonic", lambda: instant)
    obs = registry.root.http_session()
    assert registry.register("idle", obs)
    assert not registry.register("idle", registry.root.http_session())
    obs.client_line(b'{"id":1,"method":"tools/call","params":{"name":"lookup"}}')
    instant += 3601
    registry.sweep()
    assert registry.get("idle") is None
    assert load_agent_events(log.path)[0][0]["outcome"]["status"] == "no_response"


def test_http_server_without_sessions_keeps_one_session(tmp_path):
    """Otherwise a read and the send that follows it never correlate."""
    log = EventLog(tmp_path / "http.jsonl")

    class Upstream(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_POST(self):
            msg = json.loads(self.rfile.read(int(self.headers["Content-Length"])))
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.end_headers()
            self.wfile.write(json.dumps({"id": msg["id"], "result": {}}).encode())

    upstream = ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    root = Observer(log, "crm", "a")
    proxy = serve_http(f"http://127.0.0.1:{upstream.server_address[1]}", root, port=0)
    for server in (upstream, proxy):
        threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        for tool in ("get_customer", "send_email"):
            body = {"id": 1, "method": "tools/call", "params": {"name": tool}}
            urllib.request.urlopen(
                urllib.request.Request(
                    f"http://127.0.0.1:{proxy.server_address[1]}",
                    data=json.dumps(body).encode(),
                    headers={"Content-Type": "application/json"},
                ),
                timeout=5,
            ).read()
    finally:
        for server in (proxy, upstream):
            server.shutdown()
            server.server_close()
    calls = [
        e["execution"]
        for e in load_agent_events(log.path)[0]
        if e["event_type"] == "agent.tool.invoked"
    ]
    assert len(calls) == 2
    assert {c["session_id"] for c in calls} == {root.session_id}
    assert {c["correlation"] for c in calls} == {"session"}


def test_detection_reads_the_log_folder_the_proxy_writes(tmp_path, monkeypatch, capsys):
    monkeypatch.setenv("TIP_AGENT_EVENTS", str(tmp_path / "elsewhere"))
    monkeypatch.setenv("AI_TELEMETRY_DB_PATH", str(tmp_path / "tip.db"))
    EventLog(tmp_path / "elsewhere").append(call("get_customer"))
    assert detect_main([]) == 0
    assert "1 new of 1 events" in capsys.readouterr().out
