"""OpenTelemetry correlation: trace context on tool calls, OTLP/JSON span import."""

import json

import pytest

from ingestion.agent_events import (
    EventLog,
    load_agent_events,
    parse_traceparent,
    validate_agent_event,
)
from ingestion.mcp_proxy import Observer
from ingestion.otel_import import import_file, span_events

TRACE = "4bf92f3577b34da6a3ce929d0e0e4736"
TP = f"00-{TRACE}-00f067aa0ba902b7-01"


def _line(msg):
    return (json.dumps({"jsonrpc": "2.0", **msg}) + "\n").encode()


def _otlp(spans, service="support-agent-01"):
    return {
        "resourceSpans": [
            {
                "resource": {
                    "attributes": [
                        {"key": "service.name", "value": {"stringValue": service}}
                    ]
                },
                "scopeSpans": [{"spans": spans}],
            }
        ]
    }


def _span(span_id, name, attrs, start=1_765_000_000_000_000_000, ms=500, status=None):
    sp = {
        "traceId": TRACE,
        "spanId": span_id,
        "name": name,
        "startTimeUnixNano": str(start),
        "endTimeUnixNano": str(start + ms * 10**6),
        "attributes": [
            {
                "key": k,
                "value": {"intValue": str(v)}
                if isinstance(v, int)
                else {"stringValue": v},
            }
            for k, v in attrs.items()
        ],
    }
    if status:
        sp["status"] = {"code": status}
    return sp


def test_parse_traceparent():
    assert parse_traceparent(TP) == (TRACE, "00f067aa0ba902b7")
    for bad in (
        None,
        "",
        "garbage",
        f"00-{'0' * 32}-00f067aa0ba902b7-01",
        f"00-{TRACE.upper()}-00f067aa0ba902b7-01",
    ):
        assert parse_traceparent(bad) is None


def test_tool_call_records_trace_from_meta_or_header(tmp_path):
    log = tmp_path / "e.jsonl"
    obs = Observer(EventLog(log), "customer-db", "support-agent-01")
    obs.client_line(
        _line(
            {
                "id": 1,
                "method": "tools/call",
                "params": {"name": "get_customer", "_meta": {"traceparent": TP}},
            }
        )
    )
    obs.client_line(
        _line({"id": 2, "method": "tools/call", "params": {"name": "get_customer"}}),
        traceparent=TP,
    )
    obs.client_line(
        _line(
            {
                "id": 3,
                "method": "tools/call",
                "params": {"name": "get_customer", "_meta": {"executionId": "ex-9"}},
            }
        ),
        traceparent="not-a-traceparent",
    )
    for i in (1, 2, 3):
        obs.server_line(_line({"id": i, "result": {"content": []}}))
    e1, e2, e3 = load_agent_events(log)[0]
    assert e1["execution"]["trace_id"] == e2["execution"]["trace_id"] == TRACE
    assert (
        e1["execution"]["execution_id"] == TRACE
    )  # no executionId: the trace is the execution
    assert e1["execution"]["parent_span_id"] == "00f067aa0ba902b7"
    assert (
        e3["execution"]["execution_id"] == "ex-9" and "trace_id" not in e3["execution"]
    )


def test_import_keeps_allowed_attributes_only_and_classifies(tmp_path):
    doc = _otlp(
        [
            _span(
                "a" * 16,
                "chat demo-model",
                {
                    "gen_ai.system": "demo",
                    "gen_ai.request.model": "demo-model",
                    "gen_ai.usage.input_tokens": 812,
                    "gen_ai.prompt": "SECRET PROMPT",
                },
            ),
            _span(
                "b" * 16,
                "S3.PutObject",
                {
                    "rpc.system": "aws-api",
                    "cloud.provider": "aws",
                    "rpc.method": "PutObject",
                },
                status=2,
            ),
            _span(
                "c" * 16,
                "execute_tool get_customer",
                {"gen_ai.tool.name": "get_customer"},
            ),
            _span("d" * 16, "plan", {}),
        ]
    )
    events = span_events(doc)
    assert all(validate_agent_event(e) for e in events)
    by_name = {e["span"]["name"]: e["span"] for e in events}
    assert by_name["model_call"]["category"] == "model_call"
    assert by_name["model_call"]["attributes"] == {
        "gen_ai.system": "demo",
        "gen_ai.request.model": "demo-model",
        "gen_ai.usage.input_tokens": 812,
    }
    assert "SECRET PROMPT" not in json.dumps(events)
    assert "chat demo-model" not in json.dumps(events)
    assert (
        by_name["cloud_api"]["category"] == "cloud_api"
        and by_name["cloud_api"]["status"] == "error"
    )
    assert by_name["tool_call"]["category"] == "tool_call"
    assert by_name["other"]["category"] == "other"
    assert {e["actor"]["id"] for e in events} == {"support-agent-01"}
    assert {e["source"]["type"] for e in events} == {"otel"}


def test_import_is_idempotent_and_reads_collector_lines(tmp_path):
    f = tmp_path / "traces.jsonl"
    f.write_text(
        "\n".join(
            json.dumps(_otlp([_span(c * 16, "chat", {"gen_ai.system": "x"})]))
            for c in "ab"
        ),
        encoding="utf-8",
    )
    log = tmp_path / "events.jsonl"
    assert import_file(f, log) == (2, 0)
    assert import_file(f, log) == (0, 2)
    assert len(load_agent_events(log)[0]) == 2


def test_import_override_agent_and_bad_input(tmp_path):
    f = tmp_path / "t.json"
    f.write_text(json.dumps(_otlp([_span("a" * 16, "chat", {})])), encoding="utf-8")
    log = tmp_path / "e.jsonl"
    import_file(f, log, agent_id="billing-agent-02")
    assert load_agent_events(log)[0][0]["actor"]["id"] == "billing-agent-02"
    bad = _otlp([{**_span("a" * 16, "x", {}), "traceId": "nothex"}])
    with pytest.raises(ValueError):
        validate_agent_event(span_events(bad)[0])


def test_detection_ignores_spans(tmp_path):
    from tests.test_detection import Env, call

    env = Env(tmp_path)
    f = tmp_path / "t.json"
    f.write_text(
        json.dumps(_otlp([_span("a" * 16, "chat", {"gen_ai.system": "x"})])),
        encoding="utf-8",
    )
    import_file(f, env.log)
    s = env.run([call("get_customer", ex="x")])
    assert s["events_new"] == 2 and s["findings"] == 0
