"""Review P1-03 / P1-05 / P1-06: event contract, blueprint contract, unverified definitions."""

import json
import math

import pytest

from detection.blueprints import load_blueprints
from ingestion.agent_events import (
    _GENESIS,
    _chain_link,
    load_agent_events,
    validate_agent_event,
)
from tests.test_detection import Env, call, listing


def _invoked(**changes):
    e = call("get_customer")
    for path, value in changes.items():
        node = e
        *parents, leaf = path.split(".")
        for p in parents:
            node = node[p]
        if value is _DELETE:
            node.pop(leaf)
        else:
            node[leaf] = value
    return e


_DELETE = object()


@pytest.mark.parametrize(
    "path, value, needle",
    [
        ("event_time", "2026-12-01T09:00:00", "timezone"),  # naive timestamp
        ("observed_time", "2026-12-01 09:00:00", "timezone"),
        ("resource.server_id", _DELETE, "server_id"),
        ("resource.server_id", "  ", "server_id"),
        ("evidence.arguments_sha256", "g" * 64, "hex"),  # right length, not hex
        ("evidence.result_sha256", "A" * 64, "hex"),  # uppercase
        ("outcome.duration_ms", True, "duration"),  # bool is an int in Python
        ("outcome.duration_ms", math.nan, "duration"),
        ("outcome.duration_ms", math.inf, "duration"),
        ("outcome.duration_ms", -1, "duration"),
    ],
)
def test_invalid_events_are_rejected_with_a_precise_reason(path, value, needle):
    with pytest.raises(ValueError, match=needle):
        validate_agent_event(_invoked(**{path: value}))


def test_invalid_events_never_reach_the_detectors(tmp_path):
    env = Env(tmp_path)
    good = call("get_customer")
    bad = _invoked(event_time="2026-12-01T09:00:00")
    env.log.parent.mkdir(parents=True, exist_ok=True)
    lines = [(json.dumps(e) + "\n").encode("utf-8") for e in (good, bad)]
    env.log.write_bytes(b"".join(lines))
    previous = _GENESIS
    links = []
    for line in lines:
        previous = _chain_link(previous, line, "")
        links.append(previous)
    env.log.with_suffix(".chain").write_bytes(("\n".join(links) + "\n").encode("ascii"))
    valid, rejected = load_agent_events(env.log)
    assert len(valid) == 1 and "timezone" in rejected[0]["reason"]
    from detection.run import run_detection

    assert run_detection(env.log, env.db)["events_new"] == 1  # no crash in detection


_OK = """schema_version: 1
agent_id: a
owner: o
versions:
  - {version: 1, effective_from: "2026-01-01T00:00:00Z", approved_tools: {s: [x]}}
"""


@pytest.mark.parametrize(
    "body, needle",
    [
        (_OK.replace("schema_version: 1\n", ""), "schema_version"),
        (_OK.replace("owner: o", "owner: ''"), "owner"),
        (_OK.replace("[x]", "['']"), "non-empty"),
        (_OK.replace("{s: [x]}", "{'': [x]}"), "non-empty"),
        (
            _OK
            + '  - {version: 1, effective_from: "2026-02-01T00:00:00Z", approved_tools: {s: [x]}}\n',
            "version ids",
        ),
        (
            _OK
            + '  - {version: 2, effective_from: "2026-01-01T00:00:00Z", approved_tools: {s: [x]}}\n',
            "effective_from",
        ),
        (
            _OK.replace('"2026-01-01T00:00:00Z"', "2026-01-01T00:00:00Z"),
            "quoted",
        ),  # YAML would drop the offset
        (_OK.replace('"2026-01-01T00:00:00Z"', '"2026-01-01T00:00:00"'), "timezone"),
        (
            _OK.replace(
                "approved_tools: {s: [x]}",
                f"approved_tools: {{s: [x]}}, tool_hashes: {{s: {{x: {'a' * 64}}}}}",
            ),
            "approval",
        ),
    ],
)
def test_blueprint_contract_violations(tmp_path, body, needle):
    (tmp_path / "a.yaml").write_text(body, encoding="utf-8")
    with pytest.raises(ValueError, match=needle):
        load_blueprints(tmp_path)


def test_valid_blueprint_and_repo_blueprint_load(tmp_path):
    (tmp_path / "a.yaml").write_text(_OK, encoding="utf-8")
    assert load_blueprints(tmp_path)["a"][0].owner == "o"
    repo = load_blueprints()["support-agent-01"][0]
    assert repo.approved_by and repo.tool_hashes


def test_approved_but_unpinned_tool_is_unverified_not_trusted(tmp_path):
    env = Env(
        tmp_path,
        """
schema_version: 1
owner: o
agent_id: support-agent-01
versions:
  - version: 1
    effective_from: "2026-01-01T00:00:00Z"
    approved_tools: {customer-db: [get_customer]}
""",
    )
    env.run([listing({"get_customer": "a" * 64, "export_all_customers": "b" * 64})])
    env.run([listing({"get_customer": "a" * 64}, t=10)])  # seen again: reported once
    (f,) = env.findings("AGT-002")
    assert f["title"] == "Unverified tool definition" and f["severity"] == "low"
    assert (
        "get_customer" in f["reason"]
    )  # the unapproved tool is AGT-001's business, not this one's


def test_pinned_tool_is_never_reported_unverified(tmp_path):
    from tests.test_detection import _PINNED

    env = Env(tmp_path, _PINNED)
    env.run([listing({"get_customer": "a" * 64})])
    assert env.findings("AGT-002") == []


def test_null_effective_from_is_rejected(tmp_path):
    """Found by the type check: a null effective_from used to pass and crash later."""
    (tmp_path / "a.yaml").write_text(
        _OK.replace('effective_from: "2026-01-01T00:00:00Z"', "effective_from: null"),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="effective_from"):
        load_blueprints(tmp_path)
