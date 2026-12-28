"""Import OpenTelemetry spans (OTLP/JSON) next to the proxy's tool calls.

    python -m ingestion.otel_import --file traces.jsonl [--log data/agent_events] [--agent-id A]

Reads what the OpenTelemetry Collector's file exporter writes: one
ExportTraceServiceRequest JSON object per line (a single JSON document also works).
Each span becomes a ``trace.span`` event in the agent event log, so the workspace can
show an execution's model calls, cloud API calls and tool calls on one timeline,
joined by trace id.

Spans are context only: no detector or authorization decision reads them, because
their content comes from the agent's own instrumentation. Only allow-listed attributes are kept (model name, token counts, cloud service and
operation, HTTP method and host). Prompt and completion content never leaves the
span. Importing the same file twice adds nothing: event ids derive from trace and
span ids.
"""

from __future__ import annotations

import argparse
import json
import sys
import uuid
from datetime import datetime, timezone
from pathlib import Path

from ingestion.agent_events import (
    DEFAULT_EVENTS_PATH,
    events_path,
    EventLog,
    validate_evidence_config,
    load_agent_events,
    make_event,
)

ALLOWED_ATTRIBUTES = {
    "gen_ai.system",
    "gen_ai.operation.name",
    "gen_ai.request.model",
    "gen_ai.response.model",
    "gen_ai.usage.input_tokens",
    "gen_ai.usage.output_tokens",
    "cloud.provider",
    "cloud.region",
    "rpc.system",
    "rpc.service",
    "rpc.method",
    "http.request.method",
    "http.response.status_code",
    "server.address",
    "mcp.method.name",
    "gen_ai.tool.name",
}


def _value(v: dict):
    for key in ("stringValue", "boolValue", "doubleValue"):
        if key in v:
            return v[key]
    if "intValue" in v:  # OTLP/JSON encodes 64-bit ints as strings
        return int(v["intValue"])
    return None  # arrays/maps are not kept


def _attributes(items) -> dict:
    out = {}
    for item in items or []:
        value = _value(item.get("value") or {})
        if value is not None:
            out[item["key"]] = value
    return out


def _category(attrs: dict) -> str:
    if any(k.startswith("gen_ai.") for k in attrs) and "gen_ai.tool.name" not in attrs:
        return "model_call"
    if "gen_ai.tool.name" in attrs or "mcp.method.name" in attrs:
        return "tool_call"
    if "cloud.provider" in attrs or attrs.get("rpc.system") == "aws-api":
        return "cloud_api"
    return "other"


def _iso(nanos) -> str:
    return datetime.fromtimestamp(int(nanos) / 1e9, tz=timezone.utc).isoformat()


def span_events(doc: dict, agent_id: str | None = None) -> list[dict]:
    """agent-1.0 ``trace.span`` events from one ExportTraceServiceRequest."""
    events = []
    for rs in doc.get("resourceSpans") or []:
        resource = _attributes((rs.get("resource") or {}).get("attributes"))
        service = str(resource.get("service.name") or "otel")
        agent = agent_id or resource.get("tip.agent_id") or service
        for ss in rs.get("scopeSpans") or []:
            for sp in ss.get("spans") or []:
                trace_id, span_id = (
                    str(sp["traceId"]).lower(),
                    str(sp["spanId"]).lower(),
                )
                all_attrs = _attributes(sp.get("attributes"))
                start, end = (
                    int(sp["startTimeUnixNano"]),
                    int(sp.get("endTimeUnixNano") or sp["startTimeUnixNano"]),
                )
                status = (sp.get("status") or {}).get("code")
                category = _category(all_attrs)
                event = make_event(
                    "trace.span",
                    event_time=_iso(start),
                    agent_id=str(agent),
                    server_id=service,
                    session_id=trace_id,
                    execution_id=trace_id,
                    source_type="otel",
                    span={
                        "trace_id": trace_id,
                        "span_id": span_id,
                        "parent_span_id": str(sp["parentSpanId"]).lower()
                        if sp.get("parentSpanId")
                        else None,
                        "name": category,
                        "category": category,
                        "status": "error"
                        if status in (2, "STATUS_CODE_ERROR")
                        else "ok",
                        "duration_ms": round(max(0, end - start) / 1e6, 3),
                        "attributes": {
                            k: v
                            for k, v in all_attrs.items()
                            if k in ALLOWED_ATTRIBUTES
                        },
                    },
                )
                event["execution"]["trace_id"] = trace_id
                event["event_id"] = str(
                    uuid.uuid5(uuid.NAMESPACE_URL, f"otel:{trace_id}:{span_id}")
                )
                events.append(event)
    return events


def read_otlp(path: str | Path) -> list[dict]:
    text = Path(path).read_text(encoding="utf-8").strip()
    if not text:
        return []
    try:
        return [json.loads(text)]  # one JSON document
    except json.JSONDecodeError:
        return [
            json.loads(line) for line in text.splitlines() if line.strip()
        ]  # collector file exporter


def import_file(
    path, log=DEFAULT_EVENTS_PATH, agent_id: str | None = None
) -> tuple[int, int]:
    """Append new spans to the log. Returns (added, already present)."""
    validate_evidence_config()
    known = {e["event_id"] for e in load_agent_events(log)[0]}
    fresh, skipped = [], 0
    for doc in read_otlp(path):
        for event in span_events(doc, agent_id):
            if event["event_id"] in known:
                skipped += 1
                continue
            fresh.append(event)
            known.add(event["event_id"])
    if fresh:
        EventLog(log).append_many(fresh)
    return len(fresh), skipped


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        description="Import OTLP/JSON spans into the agent event log."
    )
    p.add_argument("--file", required=True)
    p.add_argument("--log", default=events_path())
    p.add_argument(
        "--agent-id",
        help="Agent the spans belong to (default: resource tip.agent_id, then service.name)",
    )
    args = p.parse_args(argv)
    added, skipped = import_file(args.file, args.log, args.agent_id)
    print(f"[OTEL] {added} span(s) imported, {skipped} already present")
    return 0


if __name__ == "__main__":
    sys.exit(main())
