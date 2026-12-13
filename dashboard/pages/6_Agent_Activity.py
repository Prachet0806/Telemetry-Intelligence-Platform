"""Agent activity (M1): tool-call timeline from tip-mcp-proxy events."""

import os
import sys
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.auth import require_page
from detection.store import read_findings
from ingestion.agent_events import DEFAULT_EVENTS_PATH, load_agent_events

require_page(st, "Agent Activity")
st.title("Agent Activity")

log_path = os.getenv("TIP_AGENT_EVENTS", str(DEFAULT_EVENTS_PATH))
st.caption(f"Source: `{log_path}` (written by `python -m ingestion.mcp_proxy`).")
if st.button("Refresh"):
    st.rerun()

events, rejected = load_agent_events(log_path)
if rejected:
    st.warning(f"{len(rejected)} malformed line(s) in the event log were rejected.")
calls = [e for e in events if e["event_type"] == "agent.tool.invoked"]
if not calls:
    st.info("No tool calls recorded yet. Run `python demo/support_agent.py` to generate some.")
    st.stop()

df = pd.DataFrame(
    {
        "time": pd.to_datetime([e["event_time"] for e in calls], utc=True),
        "agent": [e["actor"]["id"] for e in calls],
        "server": [e["resource"]["server_id"] for e in calls],
        "tool": [e["resource"]["tool_name"] for e in calls],
        "status": [e["outcome"]["status"] for e in calls],
        "duration_ms": [e["outcome"]["duration_ms"] for e in calls],
        "execution": [e["execution"]["execution_id"] for e in calls],
    }
# Stable: Windows clock ticks are coarse, so tied calls keep their logged order.
).sort_values("time", kind="stable")

agents = sorted(df["agent"].unique())
agent = st.selectbox("Agent", agents)
view = df[df["agent"] == agent]

findings = read_findings(agent_id=agent)  # filter in SQL so busy agents cannot crowd this one out

c1, c2, c3, c4, c5 = st.columns(5)
c1.metric("Tool calls", len(view))
c2.metric("Executions", view["execution"].nunique())
c3.metric("Servers", view["server"].nunique())
c4.metric("Failed calls", int((view["status"] != "success").sum()))
c5.metric("Findings", len(findings))

st.subheader("Findings")
if findings:
    st.caption("From `python -m detection.run`. Rules: docs/detection-catalogue.md.")
    st.dataframe(
        pd.DataFrame(
            [
                {
                    "severity": f["severity"],
                    "rule": f["rule_id"],
                    "title": f["title"],
                    "reason": f["reason"],
                    "blueprint": f["blueprint_version"],
                    "executions": len(f["execution_ids"]),
                    "events": len(f["evidence_event_ids"]),
                    "last_seen": f["last_seen"],
                }
                for f in findings
            ]
        ),
        use_container_width=True,
        hide_index=True,
    )
else:
    st.caption("No findings for this agent. Run `python -m detection.run` after new traffic.")

st.subheader("Tool-call timeline")
st.altair_chart(
    alt.Chart(view)
    .mark_circle(size=80)
    .encode(
        x=alt.X("time:T", title="Time (UTC)"),
        y=alt.Y("tool:N", title=None),
        color=alt.Color("status:N", title="Outcome"),
        tooltip=["time:T", "server:N", "tool:N", "status:N", "duration_ms:Q", "execution:N"],
    ),
    use_container_width=True,
)

st.subheader("Executions")
st.caption("Each execution is one task; its calls are listed in order across servers.")
chains = (
    view.groupby("execution", sort=False)
    .agg(started=("time", "min"), calls=("tool", "size"), chain=("tool", " → ".join),
         failed=("status", lambda s: int((s != "success").sum())))
    .sort_values("started", ascending=False)
    .reset_index()
)
st.dataframe(chains, use_container_width=True, hide_index=True)

listings = [e for e in events if e["event_type"] == "mcp.tools.listed"]
if listings:
    st.subheader("Tool catalogue (latest listing per server)")
    latest = {}
    for e in sorted(listings, key=lambda e: e["event_time"]):
        latest[e["resource"]["server_id"]] = e
    st.dataframe(
        pd.DataFrame(
            [
                {"server": sid, "tool": name, "definition_sha256": digest[:16] + "…"}
                for sid, e in latest.items()
                for name, digest in e["tools"].items()
            ]
        ),
        use_container_width=True,
        hide_index=True,
    )
