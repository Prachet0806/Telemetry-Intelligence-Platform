"""Review P0 fixes: proxy request registration order, one APP_ENV rule."""

import io
import json

import pytest

from ingestion.agent_events import EventLog, load_agent_events
from ingestion.mcp_proxy import Observer, _pump


def _line(msg):
    return (json.dumps({"jsonrpc": "2.0", **msg}) + "\n").encode()


class InstantServer(io.BytesIO):
    """A child stdin whose server answers inside write(), before write() even returns.

    Deterministic stand-in for the race: if the proxy forwards first and registers
    after, the reply arrives while the request is still unknown.
    """

    def __init__(self, observer, relayed):
        super().__init__()
        self.observer, self.relayed = observer, relayed

    def write(self, b):
        self.relayed.append(b)
        msg = json.loads(b)
        if "id" in msg:
            self.observer.server_line(
                _line({"id": msg["id"], "result": {"content": [], "tools": []}})
            )
        return len(b)


def test_instant_reply_is_never_lost(tmp_path):
    log = tmp_path / "e.jsonl"
    obs = Observer(EventLog(log), "s", "a")
    requests = [
        _line({"id": i, "method": "tools/call", "params": {"name": "t"}})
        for i in range(1, 6)
    ]
    requests.insert(0, _line({"id": 0, "method": "tools/list"}))
    relayed = []
    _pump(
        io.BytesIO(b"".join(requests)),
        InstantServer(obs, relayed),
        lambda b: obs._safe(obs.client_line, b),
        lambda: None,
        observe_first=True,
        on_fail=lambda b: obs._safe(obs.forget, b),
    )
    obs.close()
    events = load_agent_events(log)[0]
    calls = [e for e in events if e["event_type"] == "agent.tool.invoked"]
    assert [e["outcome"]["status"] for e in calls] == [
        "success"
    ] * 5  # exactly one each, none no_response
    assert sum(e["event_type"] == "mcp.tools.listed" for e in events) == 1
    assert b"".join(relayed) == b"".join(requests)  # bytes unchanged


def test_forward_first_order_would_lose_them(tmp_path):
    """The old order, kept as a check that the test above really exercises the race."""
    log = tmp_path / "e.jsonl"
    obs = Observer(EventLog(log), "s", "a")
    req = _line({"id": 1, "method": "tools/call", "params": {"name": "t"}})
    _pump(
        io.BytesIO(req),
        InstantServer(obs, []),
        lambda b: obs.client_line(b),
        lambda: None,
        observe_first=False,
    )
    obs.close()
    assert [e["outcome"]["status"] for e in load_agent_events(log)[0]] == [
        "no_response"
    ]


def test_undeliverable_request_is_not_reported_as_no_response(tmp_path):
    class Broken(io.BytesIO):
        def write(self, b):
            raise BrokenPipeError

    log = tmp_path / "e.jsonl"
    obs = Observer(EventLog(log), "s", "a")
    _pump(
        io.BytesIO(_line({"id": 1, "method": "tools/call", "params": {"name": "t"}})),
        Broken(),
        lambda b: obs.client_line(b),
        lambda: None,
        observe_first=True,
        on_fail=obs.forget,
    )
    obs.close()
    assert load_agent_events(log)[0] == []


@pytest.mark.parametrize(
    "env, fallback_allowed",
    [
        ("development", True),
        ("production", False),
        (None, False),
        ("staging", False),
        ("", False),
    ],
)
def test_cloudwatch_unavailable_fallback_depends_only_on_explicit_development(
    tmp_path, monkeypatch, env, fallback_allowed
):
    from ingestion import source_router
    from tests.conftest import make_valid_event

    if env is None:
        monkeypatch.delenv("APP_ENV", raising=False)
    else:
        monkeypatch.setenv("APP_ENV", env)
    raw = tmp_path / "t.json"
    raw.write_text(json.dumps([make_valid_event()]), encoding="utf-8")
    monkeypatch.setattr(source_router, "is_cloudwatch_available", lambda lg, r: False)
    if fallback_allowed:
        _, stats = source_router.load_telemetry_auto(raw_path=str(raw))
        assert stats["data_source"] == "local"
    else:
        with pytest.raises(RuntimeError, match="production fallback"):
            source_router.load_telemetry_auto(raw_path=str(raw))


@pytest.mark.parametrize("env", [None, "production", "staging"])
def test_cloudwatch_disabled_never_generates_mock_data_outside_development(
    tmp_path, monkeypatch, env
):
    from ingestion import source_router

    if env is None:
        monkeypatch.delenv("APP_ENV", raising=False)
    else:
        monkeypatch.setenv("APP_ENV", env)
    cfg = {
        **source_router._resolve_config(source_router._load_cw_config()),
        "enabled": False,
    }
    monkeypatch.setattr(source_router, "_resolve_config", lambda c: cfg)
    with pytest.raises(FileNotFoundError):  # no local file and no mock fallback
        source_router.load_telemetry_auto(raw_path=str(tmp_path / "missing.json"))
    assert not (tmp_path / "missing.json").exists()


def test_every_module_uses_the_same_rule(monkeypatch):
    import api.main
    import dashboard.auth
    import ingestion.source_router
    from common.env import is_development

    assert dashboard.auth._dev_mode is is_development
    assert api.main.is_development is is_development
    assert ingestion.source_router.is_development is is_development
