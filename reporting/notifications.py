# reporting/notifications.py
"""
Severity-based alerting.

Posts a JSON payload to a configured webhook (Slack, MS Teams, PagerDuty, ...)
when the decision severity meets or exceeds `min_severity`. The webhook URL can
be set in config/alerts.yaml or overridden with the ALERT_WEBHOOK_URL env var.

Alerting is deliberately best-effort: failures are logged, never raised, so the
pipeline always completes.
"""

from __future__ import annotations

import http.client
import json
import logging
import os
import socket
import ssl
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import yaml

logger = logging.getLogger(__name__)

_ROOT = Path(__file__).resolve().parents[1]
_ALERTS_CONFIG_PATH = _ROOT / "config" / "alerts.yaml"

_ALERT_DEFAULTS = {
    "enabled": True,
    "min_severity": "High",
    "webhook_url": "",
    "retry_attempts": 3,
    "retry_backoff_seconds": 2,
    "payload_format": "slack",  # slack | teams | pagerduty | generic
}

_SEVERITY_RANK = {"Critical": 4, "High": 3, "Moderate": 2, "Low": 1}


def _load_alert_config() -> dict:
    cfg = dict(_ALERT_DEFAULTS)
    if _ALERTS_CONFIG_PATH.exists():
        try:
            with open(_ALERTS_CONFIG_PATH, encoding="utf-8") as f:
                data = yaml.safe_load(f) or {}
        except (OSError, yaml.YAMLError) as exc:
            raise ValueError(f"[CONFIG] alerts.yaml unreadable: {exc}") from exc
        if not isinstance(data, dict):
            raise ValueError("[CONFIG] alerts.yaml must contain a YAML mapping")
        alerts = data.get("alerts", {})
        if alerts is None:
            alerts = {}
        if not isinstance(alerts, dict):
            raise ValueError("[CONFIG] alerts.yaml: 'alerts' must be a mapping")
        cfg.update(alerts)

    # Env override ONLY when set AND non-empty (empty string never disables YAML URL)
    env_url = os.getenv("ALERT_WEBHOOK_URL")
    if env_url:
        cfg["webhook_url"] = env_url
    return cfg


def should_alert(severity: str, cfg: dict | None = None) -> bool:
    """True if a severity meets/exceeds the configured alert threshold."""
    cfg = cfg or _load_alert_config()
    if not cfg.get("enabled", True):
        return False
    if not cfg.get("webhook_url"):
        return False
    if not isinstance(severity, str) or severity not in _SEVERITY_RANK:
        return False
    min_severity = cfg.get("min_severity", "High")
    if min_severity not in _SEVERITY_RANK:
        logger.warning("Unknown min_severity %r; defaulting to High.", min_severity)
        min_severity = "High"
    return _SEVERITY_RANK.get(severity, 0) >= _SEVERITY_RANK.get(min_severity, 3)


_PAGERDUTY_SEVERITY = {
    "Critical": "critical",
    "High": "error",
    "Moderate": "warning",
    "Low": "info",
}


def _redact_url(url: str) -> str:
    """Redact secrets from webhook URLs for logging."""
    if not isinstance(url, str) or not url:
        return "<no-url>"
    try:
        from urllib.parse import urlsplit

        parts = urlsplit(url)
        host = parts.hostname or ""
        return f"{parts.scheme}://{host}/***"
    except Exception:
        return "<redacted>"


def _resolve_allowed(url: str) -> str | None:
    """Resolve the webhook host once and return a public IP to connect to, else None.

    Every address the name resolves to must be public: a mix of public and private
    answers is refused. The caller connects to the returned IP itself, so DNS that
    changes after this check (rebinding) cannot redirect the request.
    """
    import ipaddress
    import socket
    from urllib.parse import urlsplit

    try:
        parts = urlsplit(url)
    except Exception:
        return None
    if (
        parts.scheme != "https"
    ):  # webhook URLs often carry their secret token in the path
        return None
    host = (parts.hostname or "").lower()
    if not host or parts.username or parts.password:
        return None
    if host in ("169.254.169.254", "metadata.google.internal"):
        return None
    if host == "localhost" or host.endswith((".localhost", ".local", ".internal")):
        return None
    try:
        addresses = socket.getaddrinfo(host, parts.port or 443, type=socket.SOCK_STREAM)
        ips = [ipaddress.ip_address(item[4][0]) for item in addresses]
    except (OSError, ValueError):
        return None
    if not ips or not all(ip.is_global for ip in ips):
        return None
    return str(ips[0])


def _is_url_allowed(url: str) -> bool:
    return _resolve_allowed(url) is not None


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """Connects to a pre-validated IP; TLS still verifies the certificate for the host name."""

    def __init__(self, host: str, ip: str, port: int, timeout: float):
        super().__init__(
            host, port, timeout=timeout, context=ssl.create_default_context()
        )
        self._ip = ip

    def connect(self):
        sock = socket.create_connection((self._ip, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self.host)


def _post(url: str, ip: str, body: bytes, headers: dict, timeout: float = 10) -> int:
    """POST to ``url`` over a connection pinned to ``ip``. Redirects are never followed."""
    from urllib.parse import urlsplit

    parts = urlsplit(url)
    path = (parts.path or "/") + (f"?{parts.query}" if parts.query else "")
    conn = _PinnedHTTPSConnection(parts.hostname, ip, parts.port or 443, timeout)
    try:
        conn.request("POST", path, body=body, headers=headers)
        resp = conn.getresponse()
        resp.read()
        return resp.status
    finally:
        conn.close()


def _build_payload(brief: dict, fmt: str, cfg: dict | None = None) -> dict[str, Any]:
    """Construct the webhook payload in the requested format."""
    severity = brief.get("Severity", "Low")
    exposure = brief.get("Estimated Financial Exposure", "N/A")
    summary = brief.get("Executive Summary", "")
    actions = brief.get("Recommended Actions", []) or []
    confidence = brief.get("Confidence Level", "N/A")
    signals = brief.get("Signal Summary", {})

    common = {
        "severity": severity,
        "estimated_financial_exposure": brief.get(
            "Estimated Financial Exposure Raw", exposure
        ),
        "summary": summary,
        "recommended_actions": actions,
        "confidence": confidence,
        "signals": signals,
        "generated_at": datetime.now(timezone.utc).isoformat(),
    }

    if fmt == "slack":
        return {
            "text": (
                f"[Decision Intelligence Alert] Severity: {severity}\n"
                f"Estimated Financial Exposure: {exposure}\n"
                f"Summary: {summary}\n"
                f"Recommended Actions: {'; '.join(actions)}"
            ),
            **common,
        }
    if fmt == "teams":
        # MS Teams expects a card structure
        return {
            "type": "message",
            "attachments": [
                {
                    "contentType": "application/vnd.microsoft.card.adaptive",
                    "content": {
                        "$schema": "http://adaptivecards.io/schemas/adaptive-card.json",
                        "type": "AdaptiveCard",
                        "version": "1.4",
                        "body": [
                            {
                                "type": "TextBlock",
                                "text": f"🚨 Decision Intelligence Alert — {severity}",
                                "weight": "Bolder",
                                "size": "Medium",
                            },
                            {
                                "type": "TextBlock",
                                "text": f"**Exposure:** {exposure}",
                                "wrap": True,
                            },
                            {"type": "TextBlock", "text": summary, "wrap": True},
                            {
                                "type": "TextBlock",
                                "text": "**Actions:**\n"
                                + "\n".join(f"• {a}" for a in actions),
                                "wrap": True,
                            },
                            {
                                "type": "TextBlock",
                                "text": f"Confidence: {confidence}",
                                "isSubtle": True,
                            },
                        ],
                    },
                }
            ],
        }
    if fmt == "pagerduty":
        # PagerDuty Events API v2 format (v2 only accepts
        # critical/error/warning/info — map our tiers accordingly).
        pd_key = (cfg or {}).get("pagerduty_routing_key", "")
        return {
            "routing_key": pd_key,
            "event_action": "trigger",
            "payload": {
                "summary": f"Decision Intelligence: {severity} severity",
                "severity": _PAGERDUTY_SEVERITY.get(severity, "warning"),
                "source": "decision-intelligence-pipeline",
                "custom_details": common,
            },
        }
    # generic: just the structured JSON
    return common


def send_severity_alert(
    brief: dict, cfg: dict | None = None, idempotency_key: str | None = None
) -> bool:
    """
    Dispatch an alert for the given decision brief if the severity warrants it.

    Parameters
    ----------
    brief : decision intelligence brief
    cfg : optional config override (used in tests; otherwise loads from YAML)

    Returns True if an alert was dispatched, False otherwise.
    """
    cfg = cfg or _load_alert_config()
    severity = brief.get("Severity", "Low")

    if not should_alert(severity, cfg):
        return False

    url = cfg.get("webhook_url", "")
    ip = _resolve_allowed(url)
    if ip is None:
        logger.warning(
            "[ALERT] Refusing to dispatch to disallowed webhook URL %s.",
            _redact_url(url),
        )
        return False
    fmt = cfg.get("payload_format", "slack")
    if fmt == "pagerduty" and not (cfg.get("pagerduty_routing_key") or "").strip():
        logger.warning("[ALERT] PagerDuty format requires pagerduty_routing_key.")
        return False
    payload = _build_payload(brief, fmt, cfg)

    try:
        attempts = int(cfg.get("retry_attempts", 3))
    except (TypeError, ValueError):
        attempts = 3
    attempts = max(1, min(attempts, 10))
    try:
        backoff = float(cfg.get("retry_backoff_seconds", 2))
    except (TypeError, ValueError):
        backoff = 2.0
    backoff = max(0.0, min(backoff, 60.0))

    for attempt in range(1, attempts + 1):
        try:
            status = _post(
                url,
                ip,
                json.dumps(payload).encode("utf-8"),
                {
                    "Content-Type": "application/json",
                    **({"Idempotency-Key": idempotency_key} if idempotency_key else {}),
                },
            )
            if not 200 <= status < 300:
                raise OSError(f"webhook returned HTTP {status}")
            logger.info(
                "[ALERT] Severity %s alert dispatched to webhook (HTTP %d, attempt %d/%d).",
                severity,
                status,
                attempt,
                attempts,
            )
            return True
        except Exception as exc:
            logger.warning(
                "[ALERT] Attempt %d/%d failed for %s alert: %s (%s).",
                attempt,
                attempts,
                severity,
                type(exc).__name__,
                exc,
            )
            if attempt < attempts:
                time.sleep(backoff * attempt)  # linear backoff
            continue

    logger.error(
        "[ALERT] All %d attempts failed for %s alert to %s.",
        attempts,
        severity,
        _redact_url(url),
    )
    return False
