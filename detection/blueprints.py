"""Blueprint contracts (blueprints/*.yaml) and tool security classes.

A blueprint lists, per version, which tools on which MCP servers an agent is
approved to call, plus its delegation expiry and revocation. Versions are
resolved by event time, so history is judged by the rules that applied then.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT_DIR = ROOT / "blueprints"
TOOL_CLASSES_PATH = ROOT / "config" / "tool_classes.yaml"


def parse_time(value) -> datetime | None:
    if value is None:
        return None
    if isinstance(value, datetime):
        # PyYAML parses unquoted timestamps to naive datetimes already in UTC.
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"timestamp must include a timezone: {value!r}")
    return dt


@dataclass(frozen=True, eq=False)  # identity hash: versions are loaded once per run
class BlueprintVersion:
    agent_id: str
    owner: str
    version: str
    effective_from: datetime
    delegation_expires: datetime | None
    revoked_at: datetime | None
    approved_tools: dict = field(default_factory=dict)  # server_id -> frozenset(tool names)
    tool_hashes: dict = field(default_factory=dict)  # server_id -> {tool: approved definition sha256}

    def allows(self, server_id: str, tool: str) -> bool:
        return tool in self.approved_tools.get(server_id, frozenset())


def _version(agent_id: str, owner: str, raw: dict, src: str) -> BlueprintVersion:
    if not isinstance(raw, dict):
        raise ValueError(f"{src}: each version must be a mapping")
    for key in ("version", "effective_from", "approved_tools"):
        if key not in raw:
            raise ValueError(f"{src}: version is missing {key!r}")
    tools = raw["approved_tools"]
    if not isinstance(tools, dict) or not all(
        isinstance(v, list) and all(isinstance(t, str) for t in v) for v in tools.values()
    ):
        raise ValueError(f"{src}: approved_tools must map server ids to lists of tool names")
    pins = raw.get("tool_hashes") or {}
    if not isinstance(pins, dict) or not all(
        isinstance(tools_, dict)
        and all(isinstance(t, str) and isinstance(h, str) and re.fullmatch(r"[0-9a-f]{64}", h) for t, h in tools_.items())
        for tools_ in pins.values()
    ):
        raise ValueError(f"{src}: tool_hashes must map server ids to {{tool: 64-hex sha256}} "
                         "(generate with python -m detection.pin_tools)")
    return BlueprintVersion(
        agent_id=agent_id,
        owner=owner,
        version=str(raw["version"]),
        effective_from=parse_time(raw["effective_from"]),
        delegation_expires=parse_time(raw.get("delegation_expires")),
        revoked_at=parse_time(raw.get("revoked_at")),
        approved_tools={s: frozenset(t) for s, t in tools.items()},
        tool_hashes={s: dict(t) for s, t in pins.items()},
    )


def load_blueprints(directory: str | Path = BLUEPRINT_DIR) -> dict[str, list[BlueprintVersion]]:
    """agent_id -> versions sorted by effective_from. Invalid files raise ValueError."""
    out: dict[str, list[BlueprintVersion]] = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not data.get("agent_id") or not isinstance(data.get("versions"), list):
            raise ValueError(f"{path.name}: needs agent_id and a list of versions")
        agent = str(data["agent_id"])
        if agent in out:
            raise ValueError(f"{path.name}: duplicate blueprint for {agent}")
        versions = [_version(agent, str(data.get("owner", "")), v, path.name) for v in data["versions"]]
        if not versions:
            raise ValueError(f"{path.name}: no versions")
        out[agent] = sorted(versions, key=lambda v: v.effective_from)
    return out


def version_at(blueprints: dict, agent_id: str, when: datetime) -> BlueprintVersion | None:
    """The blueprint version in force for this agent at ``when``, or None."""
    current = None
    for v in blueprints.get(agent_id, []):
        if v.effective_from <= when:
            current = v
    return current


def load_tool_classes(path: str | Path = TOOL_CLASSES_PATH) -> dict[tuple[str, str], frozenset]:
    """(server_id, tool) -> classes. A missing file means no tool is classified."""
    path = Path(path)
    if not path.exists():
        return {}
    data = yaml.safe_load(path.read_text(encoding="utf-8")) or {}
    out = {}
    for server, tools in (data.get("tool_classes") or {}).items():
        for tool, classes in (tools or {}).items():
            out[(server, tool)] = frozenset(classes or [])
    return out
