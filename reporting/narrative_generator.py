# reporting/narrative_generator.py

from __future__ import annotations

import logging
import os
import re
import time
from dataclasses import dataclass

logger = logging.getLogger(__name__)

DEFAULT_GENAI_NARRATIVE_MODEL = "gemini-3.8-flash"

try:
    from dotenv import load_dotenv

    load_dotenv(override=False)
except Exception:
    pass

GENAI_NARRATIVE_MODEL = (
    os.getenv("GOOGLE_GENAI_MODEL") or ""
).strip() or DEFAULT_GENAI_NARRATIVE_MODEL


def _sanitize(value, limit: int = 2000) -> str:
    s = "" if value is None else str(value)
    s = "".join(ch for ch in s if ch == "\n" or ch == "\t" or ord(ch) >= 32)
    return s[:limit]


@dataclass(frozen=True)
class NarrativeResult:
    """A briefing plus how it was produced, for quality tracking."""

    text: str
    source: str  # "genai" or "fallback"
    fallback_reason: (
        str | None
    )  # no_api_key | missing_dependency | provider_error | empty_response
    model: str | None
    latency_ms: int | None
    consistency: dict


_AMOUNT = re.compile(r"\$?\s*(\d[\d,]*(?:\.\d+)?)\s*([kKmMbB](?![a-zA-Z]))?")
_SCALE = {"k": 1e3, "m": 1e6, "b": 1e9}


def _amount(value) -> float | None:
    match = _AMOUNT.search(str(value or ""))
    if not match:
        return None
    try:
        number = float(match.group(1).replace(",", ""))
    except ValueError:
        return None
    return number * _SCALE.get((match.group(2) or "").lower(), 1)


def check_consistency(text: str, brief: dict) -> dict:
    """Does the briefing state the same severity and exposure as the brief?

    Exposure counts as stated if any amount in the text is within 1% of it,
    so "$250,000", "250,000.00" and "$250K" all match $250,000.00. When the
    brief has no numeric exposure, that half of the check is not applied.
    This is a cheap automatic check, not a substitute for human review.
    """
    severity = str(brief.get("Severity", "") or "").strip()
    # "(?!-)" stops "high-risk events" from counting as a High severity statement.
    severity_ok = (
        bool(severity)
        and re.search(rf"\b{re.escape(severity)}\b(?!-)", text or "", re.I) is not None
    )
    exposure = brief.get("Estimated Financial Exposure Raw")
    if not isinstance(exposure, (int, float)) or isinstance(exposure, bool):
        exposure = _amount(brief.get("Estimated Financial Exposure"))
    exposure_checked = exposure is not None
    exposure_ok = True
    if exposure_checked:
        amounts = []
        for m in _AMOUNT.finditer(text or ""):
            try:
                amounts.append(
                    float(m.group(1).replace(",", ""))
                    * _SCALE.get((m.group(2) or "").lower(), 1)
                )
            except ValueError:
                continue
        tolerance = max(abs(float(exposure)) * 0.01, 0.5)
        exposure_ok = any(abs(a - float(exposure)) <= tolerance for a in amounts)
    return {
        "severity_mentioned": severity_ok,
        "exposure_mentioned": exposure_ok,
        "exposure_checked": exposure_checked,
        "passed": severity_ok and exposure_ok,
    }


def generate_decision_narrative(brief: dict) -> str:
    """Executive narrative text only. See generate_decision_narrative_with_meta."""
    return generate_decision_narrative_with_meta(brief).text


def generate_decision_narrative_with_meta(brief: dict) -> NarrativeResult:
    """
    Generate a consulting-grade executive narrative from the decision brief.

    If GOOGLE_API_KEY is set, delegates to Gemini to produce a polished
    one-paragraph narrative. Otherwise returns a deterministic fallback.

    Parameters
    ----------
    brief : dict
        Output of client_brief_builder.build_client_brief()

    Returns
    -------
    NarrativeResult with a single coherent paragraph plus its source, fallback
    reason, latency and a consistency check against the brief.
    """
    severity = _sanitize(brief.get("Severity", "Low"), 50)
    exposure = _sanitize(brief.get("Estimated Financial Exposure", "N/A"), 100)
    actions = brief.get("Recommended Actions", []) or []
    actions = [_sanitize(a, 500) for a in actions][:10]
    signals = brief.get("Signal Summary", {}) or {}

    # -----------------------------------------------------------------------
    # Deterministic fallback (always works, no API needed)
    # -----------------------------------------------------------------------
    action_text = "; ".join(actions[:3]) if actions else "no immediate action required"
    fallback = (
        f"Telemetry analysis has identified a {severity.upper()} operational risk posture "
        f"with an estimated financial exposure of {exposure}. "
        f"Detection signals include: anomaly rate of {signals.get('Anomaly Rate', 'N/A')}, "
        f"high-risk events at {signals.get('High-Risk Event %', 'N/A')}, "
        f"and a baseline flag rate of {signals.get('Baseline Flag Rate', 'N/A')}. "
        f"Recommended immediate actions: {action_text}."
    )

    def _fallback(reason: str) -> NarrativeResult:
        return NarrativeResult(
            fallback, "fallback", reason, None, None, check_consistency(fallback, brief)
        )

    api_key = (os.getenv("GOOGLE_API_KEY") or "").strip()
    if not api_key:
        return _fallback("no_api_key")

    # -----------------------------------------------------------------------
    # GenAI narrative (consulting-grade)
    # -----------------------------------------------------------------------
    try:
        from google import genai  # lazy import inside try so missing dep falls back

        from explainability.prompt_templates import DECISION_NARRATIVE_PROMPT
    except ImportError as exc:
        logger.warning("GenAI narrative unavailable (missing dependency): %s", exc)
        return _fallback("missing_dependency")

    prompt = DECISION_NARRATIVE_PROMPT.format(
        severity=severity,
        exposure=exposure,
        anomaly_rate=signals.get("Anomaly Rate", "N/A"),
        high_risk_pct=signals.get("High-Risk Event %", "N/A"),
        baseline_rate=signals.get("Baseline Flag Rate", "N/A"),
        actions="\n".join(f"- {a}" for a in actions),
        confidence=brief.get("Confidence Level", "High"),
    )

    started = time.monotonic()
    try:
        client = genai.Client(api_key=api_key)
        response = client.models.generate_content(
            model=GENAI_NARRATIVE_MODEL,
            contents=prompt,
        )
        text = (getattr(response, "text", "") or "").strip()
    except Exception as exc:
        logger.warning(
            "GenAI narrative failed (%s); using fallback.", type(exc).__name__
        )
        return _fallback("provider_error")
    if not text:
        return _fallback("empty_response")
    latency_ms = int((time.monotonic() - started) * 1000)
    return NarrativeResult(
        text,
        "genai",
        None,
        GENAI_NARRATIVE_MODEL,
        latency_ms,
        check_consistency(text, brief),
    )
