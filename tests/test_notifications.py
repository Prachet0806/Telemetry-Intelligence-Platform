import pytest

from reporting.notifications import send_severity_alert, should_alert

_CFG = {
    "enabled": True,
    "webhook_url": "https://example.invalid/hook",
    "retry_attempts": 2,
    "retry_backoff_seconds": 0.01,  # fast for tests
    "payload_format": "slack",
}


def test_critical_exceeds_default_high_threshold():
    assert should_alert("Critical", _CFG)


def test_high_meets_high_threshold():
    assert should_alert("High", _CFG)


@pytest.mark.parametrize("severity", ["Moderate", "Low", "Unknown"])
def test_below_threshold_no_alert(severity):
    assert not should_alert(severity, _CFG)


def test_disabled_master_switch():
    cfg = {**_CFG, "enabled": False}
    assert not should_alert("Critical", cfg)


def test_missing_webhook_disables_alerting():
    cfg = {"enabled": True, "webhook_url": ""}
    assert not should_alert("Critical", cfg)


def test_env_url_overrides_yaml(monkeypatch):
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "https://env-override.invalid")
    cfg = {"enabled": True, "webhook_url": "https://yaml.invalid"}
    assert should_alert("Critical", cfg)  # env URL wins when set


def test_empty_env_url_does_not_override_yaml(monkeypatch):
    monkeypatch.setenv("ALERT_WEBHOOK_URL", "")
    cfg = {"enabled": True, "webhook_url": "https://yaml.invalid"}
    assert should_alert("Critical", cfg)  # empty env string does NOT override


def test_min_severity_override():
    cfg = {**_CFG, "min_severity": "Moderate"}
    assert should_alert("Moderate", cfg)


_BRIEF = {
    "Severity": "High",
    "Estimated Financial Exposure": "$100,000.00",
    "Executive Summary": "Test summary",
    "Recommended Actions": ["Action 1"],
    "Confidence Level": "High",
    "Signal Summary": {},
}


def _fake_post(monkeypatch, outcomes):
    """Each outcome is an HTTP status or an exception, used in order."""
    calls = []
    monkeypatch.setattr(
        "reporting.notifications._resolve_allowed", lambda _url: "93.184.216.34"
    )

    def post(url, ip, body, headers, timeout=10):
        calls.append((url, ip))
        out = outcomes[len(calls) - 1]
        if isinstance(out, Exception):
            raise out
        return out

    monkeypatch.setattr("reporting.notifications._post", post)
    return calls


def test_send_alert_success_on_first_try(monkeypatch):
    calls = _fake_post(monkeypatch, [200])
    assert send_severity_alert(_BRIEF, _CFG) is True
    assert calls == [("https://example.invalid/hook", "93.184.216.34")]


def test_send_alert_retry_then_success(monkeypatch):
    calls = _fake_post(monkeypatch, [OSError("network error"), 200])
    assert send_severity_alert(_BRIEF, _CFG) is True
    assert len(calls) == 2


def test_send_alert_all_retries_fail(monkeypatch):
    calls = _fake_post(monkeypatch, [OSError("down"), 503])
    assert send_severity_alert(_BRIEF, _CFG) is False
    assert len(calls) == 2  # retry_attempts=2


def test_dns_answer_with_any_private_address_is_refused(monkeypatch):
    from reporting import notifications as n

    answers = [
        (None, None, None, None, ("93.184.216.34", 443)),
        (None, None, None, None, ("10.0.0.5", 443)),
    ]
    monkeypatch.setattr(n.socket, "getaddrinfo", lambda *a, **k: answers)
    assert n._resolve_allowed("https://hooks.example/x") is None


def test_connection_is_pinned_to_the_validated_ip(monkeypatch):
    """DNS rebinding: a later lookup returning a private address must not matter."""
    from reporting import notifications as n

    lookups = iter(
        [
            [(None, None, None, None, ("93.184.216.34", 443))],
            [(None, None, None, None, ("127.0.0.1", 443))],
        ]
    )
    monkeypatch.setattr(n.socket, "getaddrinfo", lambda *a, **k: next(lookups))
    seen = {}

    def create_connection(addr, timeout=None):
        seen["addr"] = addr
        raise ConnectionRefusedError("stop before TLS")

    monkeypatch.setattr(n.socket, "create_connection", create_connection)
    ip = n._resolve_allowed("https://hooks.example/x")
    with pytest.raises(ConnectionRefusedError):
        n._post("https://hooks.example/x", ip, b"{}", {})
    assert seen["addr"] == ("93.184.216.34", 443)  # never re-resolved to 127.0.0.1


def test_payload_format_slack():
    brief = {
        "Severity": "High",
        "Estimated Financial Exposure": "$100,000.00",
        "Estimated Financial Exposure Raw": 100000.0,
        "Executive Summary": "Test",
        "Recommended Actions": ["A", "B"],
        "Confidence Level": "High",
        "Signal Summary": {"Anomaly Rate": "5%"},
    }
    # Import the private function to test
    from reporting.notifications import _build_payload

    payload = _build_payload(brief, "slack")
    assert "text" in payload
    assert "High" in payload["text"]
    assert "$100,000.00" in payload["text"]


def test_payload_format_teams():
    brief = {
        "Severity": "Critical",
        "Estimated Financial Exposure": "$500,000.00",
        "Estimated Financial Exposure Raw": 500000.0,
        "Executive Summary": "Test",
        "Recommended Actions": ["A"],
        "Confidence Level": "High",
        "Signal Summary": {},
    }
    from reporting.notifications import _build_payload

    payload = _build_payload(brief, "teams")
    assert payload["type"] == "message"
    assert "attachments" in payload
    assert "Critical" in str(payload)


def test_payload_format_pagerduty():
    brief = {
        "Severity": "High",
        "Estimated Financial Exposure": "$100,000.00",
        "Estimated Financial Exposure Raw": 100000.0,
        "Executive Summary": "Test",
        "Recommended Actions": ["A"],
        "Confidence Level": "High",
        "Signal Summary": {},
    }
    from reporting.notifications import _build_payload

    payload = _build_payload(brief, "pagerduty")
    assert payload["event_action"] == "trigger"
    # PagerDuty v2 accepts critical/error/warning/info — High maps to error.
    assert payload["payload"]["severity"] == "error"
