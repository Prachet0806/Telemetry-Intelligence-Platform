"""Which agent may use which AWS role, and when (docs/contracts.md, section 6).

Blueprints decide this; nothing here grants anything. A binding holds only while its blueprint
version is in force, not expired and not revoked. ``valid_from`` and ``valid_until`` can only
shorten that.
"""

from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone

_ALWAYS = datetime.max.replace(tzinfo=timezone.utc)
NO_KEY = "bound to an AWS role but has no active key in config/log_keys.yaml"


@dataclass(frozen=True)
class Binding:
    agent_id: str
    version: str
    role_arn: str
    exclusive: bool
    role_use: (
        str  # initial: assumed by the launcher | chained: assumed from another role
    )
    start: datetime
    end: datetime
    has_key: bool  # or had one: without any, no session of the agent can ever be proven

    def holds(self, when: datetime) -> bool:
        return self.start <= when < self.end


class Bindings:
    def __init__(self, blueprints: dict, registry: dict | None = None):
        """``registry``: the log keys. Without it every agent counts as having one."""
        keyed = None if registry is None else {k.agent_id for k in registry.values()}
        self._by_role: dict[str, list[Binding]] = defaultdict(list)
        for agent, versions in sorted(blueprints.items()):
            following = [v.effective_from for v in versions[1:]] + [_ALWAYS]
            for v, superseded in zip(versions, following):
                for p in v.cloud_principals:
                    start = max(v.effective_from, p.valid_from or v.effective_from)
                    ends = (
                        superseded,
                        v.delegation_expires,
                        v.revoked_at,
                        p.valid_until,
                    )
                    end = min(e for e in ends if e)
                    if start < end:
                        self._by_role[p.role_arn].append(
                            Binding(
                                agent,
                                v.version,
                                p.role_arn,
                                p.exclusive,
                                p.role_use,
                                start,
                                end,
                                keyed is None or agent in keyed,
                            )
                        )
        for role, bindings in self._by_role.items():
            for i, a in enumerate(bindings):
                for b in bindings[i + 1 :]:
                    if (
                        a.agent_id != b.agent_id
                        and (a.exclusive or b.exclusive)
                        and max(a.start, b.start) < min(a.end, b.end)
                    ):
                        raise ValueError(
                            f"{role} is exclusive to one agent but bound to both "
                            f"{a.agent_id} and {b.agent_id} at the same time"
                        )

    def at(self, role_arn: str, when: datetime) -> list[Binding]:
        return [b for b in self._by_role.get(role_arn, ()) if b.holds(when)]

    def describe(self, role_arn: str) -> list[list[str]]:
        """Everything a judgement about this role depends on, to notice when it changes."""
        return [
            [
                b.agent_id,
                b.version,
                str(b.exclusive),
                b.role_use,
                str(b.start),
                str(b.end),
            ]
            for b in self._by_role.get(role_arn, ())
        ]

    def without_key(self, registry: dict, now: datetime | None = None) -> list[str]:
        """Bound agents without an active key: no new session of theirs can be proven."""
        now = now or datetime.now(timezone.utc)
        keyed = {k.agent_id for k in registry.values() if k.status == "active"}
        bound = {b.agent_id for bs in self._by_role.values() for b in bs if b.end > now}
        return sorted(bound - keyed)
