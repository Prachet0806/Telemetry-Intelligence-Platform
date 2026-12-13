from ingestion import cloudwatch_connector as cwc


class _FakeClient:
    def __init__(self, groups):
        self._groups = groups
        self.last_kwargs = None

    def describe_log_groups(self, **kwargs):
        self.last_kwargs = kwargs
        return {"logGroups": [{"logGroupName": g} for g in self._groups]}


class _FakeSession:
    def __init__(self, client):
        self._client = client

    def client(self, _service):
        return self._client


def test_probe_uses_exact_pattern_not_prefix(monkeypatch):
    """
    Regression: the old probe used logGroupNamePrefix + limit=1, which
    missed the target group whenever a sibling prefix match was returned
    first. It must use an exact logGroupNamePattern.
    """
    client = _FakeClient(["CloudTrail/DefaultLogGroup"])
    monkeypatch.setattr(cwc, "_make_session", lambda region: _FakeSession(client))

    assert cwc.is_cloudwatch_available("CloudTrail/DefaultLogGroup", "us-east-1")
    assert client.last_kwargs["logGroupNamePattern"] == "CloudTrail/DefaultLogGroup"
    assert "logGroupNamePrefix" not in client.last_kwargs


def test_probe_false_when_only_sibling_group_exists(monkeypatch):
    # Sibling shares the prefix; exact group is absent.
    client = _FakeClient(["CloudTrail/SomeOtherGroup"])
    monkeypatch.setattr(cwc, "_make_session", lambda region: _FakeSession(client))

    assert not cwc.is_cloudwatch_available("CloudTrail/DefaultLogGroup", "us-east-1")


def test_probe_swallows_credential_errors(monkeypatch):
    class _ExplodingSession:
        def client(self, _):
            raise PermissionError("no creds")

    monkeypatch.setattr(cwc, "_make_session", lambda region: _ExplodingSession())
    assert not cwc.is_cloudwatch_available("any", "us-east-1")


# --- TIP-03/04: failures are explicit, never an empty "success" -------------

import pytest  # noqa: E402


class _FailingLogsClient:
    def filter_log_events(self, **_kwargs):
        raise ConnectionError("network down")


def test_fetch_failure_raises_instead_of_empty(monkeypatch):
    monkeypatch.setattr(
        cwc, "_make_session", lambda region: _FakeSession(_FailingLogsClient())
    )
    with pytest.raises(cwc.CloudWatchFetchError, match="ConnectionError"):
        cwc.fetch_cloudwatch_events("g", region="us-east-1")


@pytest.mark.parametrize(
    "window",
    [
        {"start_time": "not-a-date"},
        {"end_time": "2026-13-45"},
        {"start_time": "2026-12-02T00:00:00Z", "end_time": "2026-12-01T00:00:00Z"},
    ],
)
def test_invalid_time_window_is_fatal(monkeypatch, window):
    # Must fail before any AWS call, never silently widen to the lookback window.
    monkeypatch.setattr(cwc, "_make_session", lambda region: pytest.fail("no AWS"))
    with pytest.raises(ValueError):
        cwc.fetch_cloudwatch_events("g", region="us-east-1", **window)


def test_invalid_arguments_are_fatal():
    with pytest.raises(ValueError):
        cwc.fetch_cloudwatch_events("", region="us-east-1")
    with pytest.raises(ValueError):
        cwc.fetch_cloudwatch_events("g", max_events=0, region="us-east-1")
