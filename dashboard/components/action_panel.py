# dashboard/components/action_panel.py

import hashlib

import streamlit as st


def _stable_key(prefix: str, action: str, idx: int) -> str:
    """Generate a stable checkbox key from index + action text."""
    digest = hashlib.sha256(f"{idx}:{action}".encode()).hexdigest()[:12]
    return f"{prefix}_{idx}_{digest}"


def render_action_panel(actions: list[str], title: str = "Recommended Actions") -> None:
    """
    Render an interactive action checklist.

    Parameters
    ----------
    actions : list[str]
        List of recommended action strings from the playbook registry.
    title : str
        Optional panel title override.
    """
    st.subheader(f"📋 {title}")
    if not actions:
        st.info("No actions required at this time.")
        return

    for i, action in enumerate(actions):
        st.checkbox(str(action), key=_stable_key("action", str(action), i), value=False)

    st.caption(
        "Check off actions as they are completed. "
        "State is not persisted between sessions — use your incident tracking system to record progress."
    )


def render_urgent_actions(actions: list[str], n: int = 2) -> None:
    """
    Render the top-N actions as highlighted callouts (for executive / hero sections).
    """
    st.subheader("⚡ Priority Actions")
    for action in actions[:n]:
        st.info(f"▸ {action}")
    if len(actions) > n:
        st.caption(f"+ {len(actions) - n} additional actions on the Operations page.")
