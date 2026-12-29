"""Agent Security workspace (M4): agents, incidents with their evidence chain, activity."""

import json
import sys
from datetime import datetime, time, timedelta, timezone
from pathlib import Path

import altair as alt
import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.auth import has_scope, require_page
from detection.blueprints import load_blueprints, version_at
from detection.incidents import (
    ACTIVE,
    RANK,
    TRANSITIONS,
    finding_evidence,
    incident_detail,
    incident_owner,
    list_entities,
    list_incidents,
    name_of,
    open_incidents_by_agent,
    set_severity,
    set_status,
)
from detection.store import (
    event_page,
    evidence_events,
    integrity_incidents,
    read_findings,
)
from ingestion.agent_events import events_path

require_page(st, "Agent Activity")
st.title("Agent Security")

log_path = events_path()
st.caption(
    f"Events: `{log_path}` (from `python -m ingestion.mcp_proxy`). "
    "Findings and incidents: `python -m detection.run`."
)
if incident_owner() == "detection":
    st.caption(
        "AWS findings are not in these incidents yet: joining them is still being rehearsed "
        "(`python -m correlation.owner`)."
    )
if st.button("Refresh"):
    st.rerun()
integrity = integrity_incidents(log_path)
if integrity:
    with st.expander("Log integrity incidents"):
        st.dataframe(integrity, hide_index=True)

today = datetime.now(timezone.utc).date()
left, middle, right = st.columns(3)
days = left.date_input("Activity dates (UTC)", (today - timedelta(days=7), today))
agent_filter = middle.text_input("Filter by agent ID").strip() or None
page = int(right.number_input("Activity page", min_value=1, step=1))
if len(days) != 2:
    st.stop()
start = datetime.combine(days[0], time.min, tzinfo=timezone.utc).isoformat(
    timespec="microseconds"
)
end = datetime.combine(
    days[1] + timedelta(days=1), time.min, tzinfo=timezone.utc
).isoformat(timespec="microseconds")
calls = event_page(
    log_path,
    start=start,
    end=end,
    agent=agent_filter,
    event_type="agent.tool.invoked",
    page=page - 1,
)
# With closed incidents too, so one closed by mistake can be found and reopened.
with_findings = {name_of(e["entity_id"]): e["findings"] for e in list_entities()}
if not calls:
    st.info(
        "No verified tool calls on this page. Change the activity filters or run detection to index new events."
    )
    if not agent_filter and not with_findings:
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
).sort_values(
    "time", kind="stable"
)  # stable: coarse clocks tie; logged order is the true order

# -- agents overview ------------------------------------------------------------------
try:
    blueprints = load_blueprints()
except ValueError as exc:
    st.warning(f"Blueprints could not be loaded: {exc}")
    blueprints = {}
now = datetime.now(timezone.utc)
open_by_agent = open_incidents_by_agent()
overview = (
    df.groupby("agent")
    .agg(
        calls=("tool", "size"),
        executions=("execution", "nunique"),
        failed=("status", lambda s: int((s != "success").sum())),
        last_seen=("time", "max"),
    )
    .reset_index()
)
overview["open incidents"] = overview["agent"].map(open_by_agent).fillna(0).astype(int)
overview["blueprint"] = [
    (
        f"v{bp.version} (owner {bp.owner})"
        if (bp := version_at(blueprints, a, now))
        else "none"
    )
    for a in overview["agent"]
]
st.subheader("Agents on this activity page")
st.dataframe(
    overview.sort_values(["open incidents", "calls"], ascending=False),
    use_container_width=True,
    hide_index=True,
)

agents = (
    [agent_filter]
    if agent_filter
    else [*with_findings, *sorted(set(df["agent"]) - with_findings.keys())]
)
agent = st.selectbox("Agent or AWS principal", agents)
view = df[df["agent"] == agent]
incident_page = int(st.number_input("Incident page", min_value=1, step=1))
incidents = list_incidents(agent_id=agent, page=incident_page - 1, size=100)
findings = read_findings(
    agent_id=agent
)  # filtered in SQL so busy agents cannot crowd this one out

c1, c2, c3, c4 = st.columns(4)
c1.metric("Tool calls", len(view))
c2.metric("Executions", view["execution"].nunique())
c3.metric("Open incidents", open_by_agent.get(agent, 0))
c4.metric("Findings", with_findings.get(agent, 0))

# -- incidents and evidence chain -----------------------------------------------------
JOINED = {  # correlation/engine.py
    "same_session": "same session as the agent's own activity",
    "same_principal": "same AWS principal, no agent proven",
    "exclusive_binding": "only this agent may use the role; its session is not proven",
    "no_known_session": "same agent, but nothing else here has a known session",
    "boundary_violation": "same session, used outside the agent's approved role",
}


def table(rows: list[dict], columns: list[str]) -> None:
    st.dataframe(pd.DataFrame(rows)[columns], use_container_width=True, hide_index=True)


def joining(f: dict, rules: dict[str, str]) -> None:
    """Who the finding is about, why it is in this incident, and what changed since."""
    who = f"About **{f['entity_id']}**"
    if f["principal_entity_id"]:
        who += f", done as **{f['principal_entity_id']}**"
    st.markdown(who)
    if f["domain"] == "cloud":
        reason = f" ({f['attribution_reason']})" if f["attribution_reason"] else ""
        st.caption(f"Attribution: {f['attribution_state']}{reason}")
    if f["rationale"]:
        level = f"level {f['level']}, " if f["level"] else ""
        matched = (
            f", matched with {rules[f['matched_finding_id']]}"
            if f["matched_finding_id"] in rules
            else ""
        )
        why = JOINED.get(f["rationale"], f["rationale"])
        st.caption(f"Joined: {level}{why}{matched}")
    if f["move_count"]:
        st.caption(f"Moved between incidents {f['move_count']} time(s).")
    if f["deferred_entity_id"]:
        st.warning(
            f"Now attributed to {f['deferred_entity_id']}, but kept here because someone has "
            f"triaged this incident (since {f['deferred_at'][:19]} UTC)."
        )
    if f["retracted_at"]:
        st.warning(
            f"Withdrawn {f['retracted_at'][:19]} UTC: {f['retraction_reason']}. "
            "It no longer counts towards the severity."
        )
    if f["history"]:
        st.caption("Changes to this finding")
        table(
            f["history"],
            ["changed_at", "field", "old_value", "new_value", "actor", "reason"],
        )


st.subheader("Incidents")
if not incidents:
    st.caption("No incidents for this agent.")
else:
    st.dataframe(
        pd.DataFrame(incidents)[
            [
                *("incident_id", "status", "severity", "computed_severity", "title"),
                *("first_seen", "last_seen"),
            ]
        ],
        use_container_width=True,
        hide_index=True,
    )
    chosen = st.selectbox(
        "Investigate",
        [i["incident_id"] for i in incidents],
        format_func=lambda iid: next(
            f"{i['incident_id']} · {i['severity']} · {i['status']} · {i['title']}"
            for i in incidents
            if i["incident_id"] == iid
        ),
    )
    detail = incident_detail(chosen)
    if detail is None:
        st.warning("This incident is no longer available. Refresh the activity page.")
        st.stop()
    st.markdown(
        f"**{detail['title']}** — about **{detail['entity_id']}**, severity **{detail['severity']}** "
        f"(from its findings: **{detail['computed_severity']}**), status **{detail['status']}**, "
        f"confidence **{detail['confidence']}**, activity {detail['first_seen'][:19]} → {detail['last_seen'][:19]} UTC"
    )

    st.markdown(
        "**Evidence chain:** finding → rule version → blueprint version in force → events and their hashes"
    )
    if detail["links"]:
        st.markdown("**Linked incidents**")
        table(
            [
                {
                    **link,
                    "link": (
                        "moved to" if link["from_id"] == chosen else "moved here from"
                    )
                    if link["kind"] == "re_attributed_to"
                    else "related to",
                    "incident": link["to_id"]
                    if link["from_id"] == chosen
                    else link["from_id"],
                }
                for link in detail["links"]
            ],
            ["link", "incident", "finding_id", "reason", "created_at"],
        )
    for f in detail["findings"]:
        bp = (
            f"blueprint v{f['blueprint_version']}"
            if f["blueprint_version"]
            else "no blueprint in force"
        )
        with st.expander(
            f"{f['rule_id']} v{f['rule_version']} · {f['severity']} · {f['title']}",
            expanded=True,
        ):
            st.write(f"{f['reason']} · {bp} · confidence {f['confidence']}")
            st.caption(f"First response: {f['response']}")
            joining(f, {o["finding_id"]: o["rule_id"] for o in detail["findings"]})
            if f["domain"] == "cloud":
                st.dataframe(
                    pd.DataFrame(f["cloud_events"]),
                    use_container_width=True,
                    hide_index=True,
                )
                continue
            events_by_id = {
                event["event_id"]: event
                for event in evidence_events(log_path, f["evidence_event_ids"])
            }
            count = f.get("total_evidence_count")
            if count is not None:
                st.caption(f"Latest evaluation included {count} evidence events.")
            rows, missing = [], 0
            for eid in f["evidence_event_ids"]:
                e = events_by_id.get(eid)
                if e is None:
                    missing += 1
                elif e["event_type"] == "mcp.tools.listed":
                    rows.append(
                        {
                            "time": e["event_time"][:23],
                            "server": e["source"]["name"],
                            "call": "tools/list",
                            "outcome": "listing",
                            "execution": "-",
                            "hashes": "; ".join(
                                f"{t}={h[:12]}" for t, h in e["tools"].items()
                            ),
                        }
                    )
                else:
                    ev = e["evidence"]
                    rows.append(
                        {
                            "time": e["event_time"][:23],
                            "server": e["resource"]["server_id"],
                            "call": e["resource"]["tool_name"],
                            "outcome": e["outcome"]["status"],
                            "execution": e["execution"]["execution_id"],
                            "hashes": f"args {ev['arguments_sha256'][:12]} · result "
                            f"{(ev['result_sha256'] or '-')[:12]}",
                        }
                    )
            if rows:
                st.dataframe(
                    pd.DataFrame(rows), use_container_width=True, hide_index=True
                )
            if missing:
                st.caption(
                    f"{missing} evidence event(s) are no longer in this log (retention or another log path)."
                )

    st.markdown("**Status history**")
    st.dataframe(
        pd.DataFrame(detail["history"])[
            ["changed_at", "old_status", "new_status", "actor", "reason"]
        ],
        use_container_width=True,
        hide_index=True,
    )

    if has_scope(st, "tip:export"):
        if st.button("Prepare export"):  # reads every stored event, so only on request
            for f in detail["findings"]:
                f["evidence"] = finding_evidence(f["finding_id"], log_path)
            st.download_button(
                "Download incident and evidence",
                json.dumps(detail, indent=2),
                file_name=f"{chosen}.json",
                mime="application/json",
            )

    def triage(change, value: str, reason: str) -> None:
        try:
            change(chosen, value, st.session_state.get("username", "unknown"), reason)
            st.rerun()
        except (ValueError, KeyError) as exc:
            st.error(str(exc))

    if not has_scope(st, "tip:triage"):
        st.caption("Your role can read incidents but not change them.")
    else:
        with st.form(f"triage-{chosen}"):
            new_status = st.selectbox("Move to", sorted(TRANSITIONS[detail["status"]]))
            reason = st.text_input(
                "Reason (required to resolve or mark false positive)"
            )
            if st.form_submit_button("Update status"):
                triage(set_status, new_status, reason)
        if detail["status"] in ACTIVE:
            with st.form(f"severity-{chosen}"):
                severity = st.selectbox(
                    "Severity", list(RANK), index=list(RANK).index(detail["severity"])
                )
                why = st.text_input("Reason for the new severity")
                if st.form_submit_button("Change severity"):
                    triage(set_severity, severity, why)

context = [f for f in findings if f["severity"] == "low"]
if context:
    with st.expander(
        f"Low-severity findings ({len(context)}): novel behaviour, reviewed with incidents"
    ):
        st.dataframe(
            pd.DataFrame(context)[["rule_id", "title", "reason", "last_seen"]],
            use_container_width=True,
            hide_index=True,
        )

# -- activity --------------------------------------------------------------------------
st.subheader("Tool-call timeline")
st.altair_chart(
    alt.Chart(view)
    .mark_circle(size=80)
    .encode(
        x=alt.X("time:T", title="Time (UTC)"),
        y=alt.Y("tool:N", title=None),
        color=alt.Color("status:N", title="Outcome"),
        tooltip=[
            "time:T",
            "server:N",
            "tool:N",
            "status:N",
            "duration_ms:Q",
            "execution:N",
        ],
    ),
    use_container_width=True,
)

st.subheader("Executions")
st.caption("Each execution is one task; its calls are listed in order across servers.")
chains = (
    view.groupby("execution", sort=False)
    .agg(
        started=("time", "min"),
        calls=("tool", "size"),
        chain=("tool", " → ".join),
        failed=("status", lambda s: int((s != "success").sum())),
    )
    .sort_values("started", ascending=False)
    .reset_index()
)
st.dataframe(chains, use_container_width=True, hide_index=True)

# -- traces: tool calls next to the agent's model and cloud calls ---------------------
traced = sorted(
    {
        e["execution"]["trace_id"]
        for e in calls
        if e["actor"]["id"] == agent and e["execution"].get("trace_id")
    }
)
if traced:
    st.subheader("Execution traces")
    st.caption(
        "Tool calls from the proxy joined by W3C trace id with spans imported by "
        "`python -m ingestion.otel_import` (model calls, cloud API calls)."
    )
    tid = st.selectbox("Trace", traced)
    events = event_page(
        log_path, start=start, end=end, agent=agent, event_type="trace.span"
    )
    rows = [
        {
            "time": e["event_time"][:23],
            "kind": "tool call (proxy)",
            "name": f"{e['resource']['server_id']}:{e['resource']['tool_name']}",
            "duration_ms": e["outcome"]["duration_ms"],
            "status": e["outcome"]["status"],
        }
        for e in calls
        if e["actor"]["id"] == agent and e["execution"].get("trace_id") == tid
    ]
    rows += [
        {
            "time": e["event_time"][:23],
            "kind": e["span"]["category"].replace("_", " "),
            "name": e["span"]["name"]
            + (
                f" ({model})"
                if (model := e["span"]["attributes"].get("gen_ai.request.model"))
                and model not in e["span"]["name"]
                else ""
            ),
            "duration_ms": e["span"]["duration_ms"],
            "status": e["span"]["status"],
        }
        for e in events
        if e["event_type"] == "trace.span" and e["span"]["trace_id"] == tid
    ]
    st.dataframe(
        pd.DataFrame(rows).sort_values("time", kind="stable"),
        use_container_width=True,
        hide_index=True,
    )

listings = event_page(
    log_path, start=start, end=end, agent=agent, event_type="mcp.tools.listed"
)
if listings:
    st.subheader("Tool catalogue in the selected interval")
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
