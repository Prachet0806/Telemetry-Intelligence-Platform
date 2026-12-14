# dashboard/pages/5_History.py
"""Historical dashboards (#17): time-series of severity, exposure, anomaly rate."""

import json
import sys
from pathlib import Path

import pandas as pd
import streamlit as st

PROJECT_ROOT = Path(__file__).resolve().parents[2]
if str(PROJECT_ROOT) not in sys.path:
    sys.path.insert(0, str(PROJECT_ROOT))

from dashboard.auth import require_page
from reporting.run_store import latest_artifact_path

require_page(st, "History")
st.title("History & Trends")

try:
    from reporting.history_store import get_brief, list_runs

    runs = list_runs(limit=100)
except Exception as exc:
    st.error(f"History unavailable: {exc}")
    st.stop()

if not runs:
    st.info("No historical runs yet. Run the pipeline at least twice.")
    st.stop()

df = pd.DataFrame(runs)
st.line_chart(df.set_index("timestamp")[["exposure"]])
st.line_chart(df.set_index("timestamp")[["anomaly_rate", "high_risk_pct"]])
st.dataframe(df, use_container_width=True)
st.download_button(
    "Download run history (.csv)", df.to_csv(index=False), "run_history.csv", "text/csv"
)

# ---------------------------------------------------------------------------
# Recommendation follow-through: which actions do people actually act on?
# ---------------------------------------------------------------------------
st.divider()
st.subheader("Recommendation follow-through")
try:
    from reporting.recommendation_metrics import follow_through, summary

    ft = follow_through()
except Exception as exc:
    ft = None
    st.warning(f"Follow-through unavailable: {type(exc).__name__}")
if ft is not None and ft.empty:
    st.info("No triage activity yet. Update action statuses on the Operations page.")
elif ft is not None:
    s = summary(ft)
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Actions recommended", f"{s['recommended']:,}")
    c2.metric("Done", f"{s['done_rate']:.0%}")
    c3.metric("Skipped", f"{s['skip_rate']:.0%}")
    c4.metric("Still open or in progress", f"{1 - s['resolved_rate']:.0%}")
    if s["most_skipped"]:
        st.caption(
            f"Most often skipped: {s['most_skipped']}. Skip reasons below show why."
        )
    chart = ft.set_index("title")[["done_rate", "skip_rate"]].rename(
        columns={"done_rate": "Done", "skip_rate": "Skipped"}
    )
    st.bar_chart(chart, horizontal=True)
    st.dataframe(
        ft,
        column_config={
            "done_rate": st.column_config.NumberColumn("Done rate", format="percent"),
            "skip_rate": st.column_config.NumberColumn("Skip rate", format="percent"),
            "resolved_rate": st.column_config.NumberColumn(
                "Resolved rate", format="percent"
            ),
            "median_hours_to_done": st.column_config.NumberColumn(
                "Median hours to done", format="%.1f"
            ),
            "recent_skip_reasons": "Recent skip reasons",
        },
        width="stretch",
        hide_index=True,
    )
    st.caption(
        "Time to done runs from the pipeline run that recommended the action to its first move to done. "
        "An action that keeps getting skipped is a candidate to reword, re-route or drop from the playbook."
    )
    st.download_button(
        "Download follow-through (.csv)",
        ft.to_csv(index=False),
        "recommendation_follow_through.csv",
        "text/csv",
    )

# ---------------------------------------------------------------------------
# Executive briefing quality
# ---------------------------------------------------------------------------
st.divider()
st.subheader("Executive briefing quality")
try:
    from reporting.narrative_log import narrative_quality

    q = narrative_quality()
except Exception as exc:
    q = None
    st.warning(f"Briefing quality unavailable: {type(exc).__name__}")
if q is not None and not q["briefings"]:
    st.info("No briefings logged yet. Open the Executive page to generate one.")
elif q is not None:

    def _pct(v):
        return "n/a" if v is None else f"{v:.0%}"

    b1, b2, b3, b4 = st.columns(4)
    b1.metric("Briefings generated", q["briefings"])
    b2.metric("Written by Gemini", _pct(q["genai_share"]))
    b3.metric("Gemini consistency pass rate", _pct(q["genai_consistency_pass_rate"]))
    b4.metric(
        "Gemini latency p50 / p95",
        "n/a"
        if q["genai_p50_latency_ms"] is None
        else f"{q['genai_p50_latency_ms'] / 1000:.1f}s / {q['genai_p95_latency_ms'] / 1000:.1f}s",
    )
    if q["fallback_reasons"]:
        st.caption(
            "Template fallbacks by reason: "
            + ", ".join(
                f"{k.replace('_', ' ')} ({v})"
                for k, v in sorted(q["fallback_reasons"].items())
            )
        )
    st.caption(
        "Consistency = the briefing states the same severity and dollar exposure as the brief. "
        "It is a cheap automatic check, not a substitute for human review."
    )

sel = st.selectbox("Inspect run", [r["run_id"] for r in runs])
if sel:
    st.json(get_brief(sel) or {})
    csv_path = latest_artifact_path("metrics.json", PROJECT_ROOT / "data" / "processed")
    try:
        m = json.loads(csv_path.read_text(encoding="utf-8"))
        st.download_button(
            "Download latest metrics.json", json.dumps(m, indent=2), "metrics.json"
        )
    except Exception:
        pass
