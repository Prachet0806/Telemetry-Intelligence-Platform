"""Blueprint contracts (blueprints/*.yaml) and tool security classes.

A blueprint lists, per version, which tools on which MCP servers an agent is
approved to call, plus its delegation expiry and revocation. Versions are
resolved by event time, so history is judged by the rules that applied then.
"""

from __future__ import annotations

import re
import os
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
BLUEPRINT_DIR = ROOT / "blueprints"
TOOL_CLASSES_PATH = ROOT / "config" / "tool_classes.yaml"


def parse_time(value) -> datetime:
    """A timezone-aware datetime from an ISO-8601 string (or an aware/YAML datetime)."""
    if isinstance(value, datetime):
        # PyYAML parses unquoted timestamps to naive datetimes already in UTC.
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    else:
        dt = datetime.fromisoformat(str(value).replace("Z", "+00:00"))
    if dt.tzinfo is None:
        raise ValueError(f"timestamp must include a timezone: {value!r}")
    return dt


@dataclass(frozen=True)
class CloudPrincipal:
    """An AWS role this version lets the agent use (schema version 2)."""

    role_arn: str
    exclusive: bool
    role_use: str  # initial | chained
    valid_from: datetime | None = None
    valid_until: datetime | None = None


@dataclass(frozen=True, eq=False)  # identity hash: versions are loaded once per run
class BlueprintVersion:
    agent_id: str
    owner: str
    version: str
    effective_from: datetime
    delegation_expires: datetime | None
    revoked_at: datetime | None
    approved_tools: dict = field(
        default_factory=dict
    )  # server_id -> frozenset(tool names)
    tool_hashes: dict = field(
        default_factory=dict
    )  # server_id -> {tool: approved definition sha256}
    approved_by: str = ""  # who approved the pinned definitions (governance provenance)
    cloud_principals: tuple[CloudPrincipal, ...] = ()

    def allows(self, server_id: str, tool: str) -> bool:
        return tool in self.approved_tools.get(server_id, frozenset())


# The blueprint contracts understood here. 2 adds cloud_principals; it is provisional until
# GenAI IAM Governance agrees it and its exporter's own file loads.
SCHEMA_VERSIONS = (1, 2)
_ROLE_ARN = re.compile(r"arn:aws[a-z-]*:iam::\d{12}:role/[\w+=,.@/-]+", re.ASCII)


def _bp_time(value, field: str, src: str) -> datetime | None:
    """Blueprint timestamps must be quoted ISO-8601 strings with an explicit offset.

    PyYAML turns an unquoted timestamp into a datetime and drops its offset, so a
    missing timezone could not be told apart from UTC.
    """
    if value is None:
        return None
    if not isinstance(value, str):
        raise ValueError(
            f'{src}: {field} must be a quoted ISO-8601 string with a timezone, e.g. "2026-01-01T00:00:00Z"'
        )
    try:
        return parse_time(value)
    except ValueError as exc:
        raise ValueError(f"{src}: {field}: {exc}") from exc


def _names(value) -> bool:
    return isinstance(value, str) and value.strip() != ""


def _cloud_principals(raw: dict, schema: int, src: str) -> tuple[CloudPrincipal, ...]:
    if "cloud_principals" not in raw:
        return ()
    entries = raw["cloud_principals"]
    if schema < 2:
        raise ValueError(f"{src}: cloud_principals needs schema_version 2")
    if not isinstance(entries, list) or not all(isinstance(e, dict) for e in entries):
        raise ValueError(f"{src}: cloud_principals must be a list of mappings")
    out = []
    for e in entries:
        unknown = set(e) - set(CloudPrincipal.__dataclass_fields__)
        if unknown:
            raise ValueError(
                f"{src}: unknown cloud_principals key {sorted(unknown)[0]!r}"
            )
        role = e.get("role_arn")
        if not isinstance(role, str) or not _ROLE_ARN.fullmatch(role):
            raise ValueError(f"{src}: role_arn must be a full IAM role ARN")
        # Required, with no default: guessing either one wrongly hides or invents violations.
        if not isinstance(e.get("exclusive"), bool):
            raise ValueError(f"{src}: {role} needs exclusive: true or false")
        if e.get("role_use") not in ("initial", "chained"):
            raise ValueError(f"{src}: {role} needs role_use: initial or chained")
        out.append(
            CloudPrincipal(
                role,
                e["exclusive"],
                e["role_use"],
                _bp_time(e.get("valid_from"), "valid_from", src),
                _bp_time(e.get("valid_until"), "valid_until", src),
            )
        )
    if len({p.role_arn for p in out}) != len(out):
        raise ValueError(f"{src}: a role is listed twice in one version")
    return tuple(out)


def _version(
    agent_id: str, owner: str, raw: dict, src: str, schema: int = 1
) -> BlueprintVersion:
    if not isinstance(raw, dict):
        raise ValueError(f"{src}: each version must be a mapping")
    for key in ("version", "effective_from", "approved_tools"):
        if key not in raw:
            raise ValueError(f"{src}: version is missing {key!r}")
    tools = raw["approved_tools"]
    if not isinstance(tools, dict) or not all(
        _names(s) and isinstance(v, list) and all(_names(t) for t in v)
        for s, v in tools.items()
    ):
        raise ValueError(
            f"{src}: approved_tools must map non-empty server ids to lists of non-empty tool names"
        )
    pins = raw.get("tool_hashes") or {}
    if not isinstance(pins, dict) or not all(
        isinstance(tools_, dict)
        and all(
            isinstance(t, str)
            and isinstance(h, str)
            and re.fullmatch(r"[0-9a-f]{64}", h)
            for t, h in tools_.items()
        )
        for tools_ in pins.values()
    ):
        raise ValueError(
            f"{src}: tool_hashes must map server ids to {{tool: 64-hex sha256}} "
            "(generate with python -m detection.pin_tools)"
        )
    principals = _cloud_principals(raw, schema, src)
    approval = raw.get("approval")
    if (pins or principals) and not (
        isinstance(approval, dict) and _names(approval.get("by")) and approval.get("at")
    ):
        raise ValueError(
            f"{src}: {'pinned tool hashes' if pins else 'cloud_principals'} need approval "
            "provenance: approval: {by: ..., at: ...}"
        )
    if approval is not None:
        _bp_time(approval.get("at"), "approval.at", src)
    if not _names(str(raw["version"])):
        raise ValueError(f"{src}: version must be non-empty")
    effective_from = _bp_time(raw["effective_from"], "effective_from", src)
    if effective_from is None:
        raise ValueError(f"{src}: effective_from must be set")
    return BlueprintVersion(
        agent_id=agent_id,
        owner=owner,
        version=str(raw["version"]),
        effective_from=effective_from,
        delegation_expires=_bp_time(
            raw.get("delegation_expires"), "delegation_expires", src
        ),
        revoked_at=_bp_time(raw.get("revoked_at"), "revoked_at", src),
        approved_tools={s: frozenset(t) for s, t in tools.items()},
        tool_hashes={s: dict(t) for s, t in pins.items()},
        approved_by=str((approval or {}).get("by") or ""),
        cloud_principals=principals,
    )


def load_blueprints(
    directory: str | Path = BLUEPRINT_DIR,
) -> dict[str, list[BlueprintVersion]]:
    """agent_id -> versions sorted by effective_from. Invalid files raise ValueError."""
    out: dict[str, list[BlueprintVersion]] = {}
    for path in sorted(Path(directory).glob("*.yaml")):
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(data, dict) or not isinstance(data.get("versions"), list):
            raise ValueError(
                f"{path.name}: needs agent_id, owner, schema_version and a list of versions"
            )
        schema = data.get("schema_version")
        if isinstance(schema, bool) or schema not in SCHEMA_VERSIONS:
            raise ValueError(f"{path.name}: schema_version must be 1 or 2")
        if not _names(data.get("agent_id")) or not _names(data.get("owner")):
            raise ValueError(f"{path.name}: agent_id and owner must be non-empty")
        agent = str(data["agent_id"])
        if agent in out:
            raise ValueError(f"{path.name}: duplicate blueprint for {agent}")
        versions = [
            _version(agent, str(data["owner"]), v, path.name, schema)
            for v in data["versions"]
        ]
        if not versions:
            raise ValueError(f"{path.name}: no versions")
        for attr, label in (
            ("version", "version ids"),
            ("effective_from", "effective_from times"),
        ):
            values = [getattr(v, attr) for v in versions]
            if len(set(values)) != len(values):
                raise ValueError(
                    f"{path.name}: {label} must be unique (version resolution would be ambiguous)"
                )
        out[agent] = sorted(versions, key=lambda v: v.effective_from)
    return out


def version_at(
    blueprints: dict, agent_id: str, when: datetime
) -> BlueprintVersion | None:
    """The blueprint version in force for this agent at ``when``, or None."""
    current = None
    for v in blueprints.get(agent_id, []):
        if v.effective_from <= when:
            current = v
    return current


def load_tool_classes(
    path: str | Path | None = None,
) -> dict[tuple[str, str], frozenset]:
    """Load and validate classes keyed by upstream server and tool."""
    path = Path(path or os.getenv("TIP_TOOL_CLASSES_PATH") or TOOL_CLASSES_PATH)

    class UniqueKeysLoader(yaml.SafeLoader):
        def construct_mapping(self, node, deep=False):
            self.flatten_mapping(node)
            keys: set[str] = set()
            for key_node, _ in node.value:
                key = self.construct_object(key_node, deep=deep)
                if not isinstance(key, str) or key in keys:
                    raise ValueError(
                        f"{path}: invalid or duplicate classification key {key!r}"
                    )
                keys.add(key)
            return super().construct_mapping(node, deep=deep)

    data = yaml.load(path.read_text(encoding="utf-8"), Loader=UniqueKeysLoader)  # nosec B506
    if not isinstance(data, dict) or not isinstance(data.get("tool_classes"), dict):
        raise ValueError(f"{path}: tool_classes must be a mapping")
    allowed = {"sensitive_read", "bulk_sensitive_read", "external_write"}
    out = {}
    for server, tools in data["tool_classes"].items():
        if (
            not isinstance(server, str)
            or not server.strip()
            or not isinstance(tools, dict)
        ):
            raise ValueError(
                f"{path}: expected a non-empty server name and a tool mapping"
            )
        for tool, classes in tools.items():
            if not isinstance(tool, str) or not tool.strip():
                raise ValueError(f"{path}: expected a non-empty tool name for {server}")
            if not isinstance(classes, list) or not all(
                isinstance(c, str) and c in allowed for c in classes
            ):
                raise ValueError(
                    f"{path}: {server}/{tool} must list recognized classes"
                )
            if "bulk_sensitive_read" in classes and "sensitive_read" not in classes:
                raise ValueError(
                    f"{path}: {server}/{tool} bulk reads require sensitive_read"
                )
            out[(server, tool)] = frozenset(classes)
    return out
