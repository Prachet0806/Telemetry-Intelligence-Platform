"""Agent-security detectors (M2). Catalogue: docs/detection-catalogue.md.

Each detector takes the new events of a run (sorted by event time) and a
read-only context, and returns findings. Detectors are batch-oriented rather
than per-event because several of them reason over windows and executions.

Deterministic rules (AGT-001..005) depend only on the events, the blueprint in
force at each event's time and the trusted tool hashes. Behavioral rules
(AGT-006..007) compare against persistent per-agent baselines and stay silent
until those baselines have warmed up. No anomaly score ever decides
authorization: that is the blueprint's job.
"""

from __future__ import annotations

import hashlib
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from math import sqrt
from statistics import mean, pstdev

from detection.blueprints import BlueprintVersion, parse_time, version_at

MAX_EVIDENCE = 200  # cap stored evidence ids per finding; counts stay exact in the reason
FAILED = {"tool_error", "rpc_error"}


@dataclass
class Finding:
    rule_id: str
    rule_version: str
    title: str
    severity: str  # low | medium | high
    confidence: str  # high = deterministic, medium = behavioral
    agent_id: str
    key: str  # identity of the finding within its rule; reruns merge on it
    reason: str
    evidence_event_ids: list[str]
    execution_ids: list[str]
    first_seen: str
    last_seen: str
    blueprint_version: str | None = None

    @property
    def finding_id(self) -> str:
        return hashlib.sha256(f"{self.rule_id}|{self.key}".encode()).hexdigest()[:24]


@dataclass
class Context:
    blueprints: dict
    tool_classes: dict  # (server_id, tool) -> frozenset of classes
    store: object  # DetectionStore, read before this run's commit
    thresholds: dict = field(default_factory=dict)

    def cfg(self, section: str, key: str, default):
        return (self.thresholds.get(section) or {}).get(key, default)


# -- helpers ----------------------------------------------------------------------


def when(e: dict) -> datetime:
    return parse_time(e["event_time"])


def invoked(events):
    return [e for e in events if e["event_type"] == "agent.tool.invoked"]


def tool_of(e: dict) -> tuple[str, str]:
    return e["resource"]["server_id"], e["resource"]["tool_name"]


def _finding(rule, version, title, severity, confidence, key, reason, evs, bp: BlueprintVersion | None = None):
    return Finding(
        rule_id=rule,
        rule_version=version,
        title=title,
        severity=severity,
        confidence=confidence,
        agent_id=evs[0]["actor"]["id"],
        key=key,
        reason=reason,
        evidence_event_ids=[e["event_id"] for e in evs][:MAX_EVIDENCE],
        execution_ids=sorted({e["execution"]["execution_id"] for e in evs}),
        first_seen=min(e["event_time"] for e in evs),
        last_seen=max(e["event_time"] for e in evs),
        blueprint_version=bp.version if bp else None,
    )


def bucket_start(t: datetime, minutes: int) -> str:
    """Start of the UTC bucket of ``minutes`` that contains ``t`` (epoch-aligned)."""
    ts = int(t.timestamp())
    return datetime.fromtimestamp(ts - ts % (minutes * 60), tz=timezone.utc).isoformat()


def executions(events) -> dict[tuple[str, str], list[dict]]:
    """(agent, execution_id) -> its tool calls in order."""
    out: dict = defaultdict(list)
    for e in invoked(events):
        out[(e["actor"]["id"], e["execution"]["execution_id"])].append(e)
    return out


def sequence_bigrams(calls: list[dict]) -> list[tuple[str, str]]:
    names = ["^"] + [f"{s}:{t}" for s, t in map(tool_of, calls)]
    return list(zip(names, names[1:]))


# -- deterministic ------------------------------------------------------------------


def unapproved_tool(events, ctx: Context) -> list[Finding]:
    """AGT-001: a call to a tool the blueprint in force does not approve (or no blueprint)."""
    groups: dict = defaultdict(list)
    for e in invoked(events):
        bp = version_at(ctx.blueprints, e["actor"]["id"], when(e))
        server, tool = tool_of(e)
        if bp is None or not bp.allows(server, tool):
            groups[(e["actor"]["id"], server, tool, e["execution"]["execution_id"], bp)].append(e)
    out = []
    for (agent, server, tool, ex, bp), evs in groups.items():
        why = (f"no blueprint in force for {agent}" if bp is None
               else f"{server}:{tool} is not approved in blueprint v{bp.version}")
        out.append(_finding("AGT-001", "1", "Unapproved tool invoked", "high", "high",
                            f"{agent}|{server}|{tool}|{ex}", f"{why} ({len(evs)} call(s))", evs, bp))
    return out


def tool_definition_drift(events, ctx: Context) -> list[Finding]:
    """AGT-002: a tool definition differs from the hash pinned in the agent's blueprint, or,
    for an unpinned tool, from the first hash seen (trust on first use)."""
    trusted = dict(ctx.store.tool_hashes())
    out = []
    for e in events:
        if e["event_type"] != "mcp.tools.listed":
            continue
        server = e["source"]["name"]
        bp = version_at(ctx.blueprints, e["actor"]["id"], when(e))
        pins = bp.tool_hashes.get(server, {}) if bp else {}
        for tool, digest in e["tools"].items():
            if tool in pins:  # pinned: checked from the very first listing, never learned
                expected, why = pins[tool], f"hash pinned in blueprint v{bp.version}"
            else:
                expected, why = trusted.setdefault((server, tool), digest), "first hash seen"
            if expected != digest:
                out.append(_finding("AGT-002", "2", "Tool definition differs from the approved one", "high", "high",
                                    f"{server}|{tool}|{digest}",
                                    f"{server}:{tool} definition hash is {digest[:12]}, expected {expected[:12]} ({why})",
                                    [e], bp))
    return out


def expired_delegation(events, ctx: Context) -> list[Finding]:
    """AGT-003: a call after the blueprint's delegation expired or was revoked."""
    groups: dict = defaultdict(list)
    for e in invoked(events):
        t, bp = when(e), version_at(ctx.blueprints, e["actor"]["id"], when(e))
        if bp is None:
            continue
        if bp.revoked_at and t >= bp.revoked_at:
            groups[(e["actor"]["id"], bp, "revoked", e["execution"]["execution_id"])].append(e)
        elif bp.delegation_expires and t >= bp.delegation_expires:
            groups[(e["actor"]["id"], bp, "expired", e["execution"]["execution_id"])].append(e)
    return [
        _finding("AGT-003", "1", "Agent acted on expired or revoked authority", "high", "high",
                 f"{agent}|{bp.version}|{state}|{ex}",
                 f"blueprint v{bp.version} delegation {state} "
                 f"({(bp.revoked_at if state == 'revoked' else bp.delegation_expires).isoformat()}); "
                 f"{len(evs)} call(s) after it", evs, bp)
        for (agent, bp, state, ex), evs in groups.items()
    ]


def denied_retry_burst(events, ctx: Context) -> list[Finding]:
    """AGT-004: many failed calls by one agent in a short window (probing)."""
    n = int(ctx.cfg("denied_retry_burst", "min_failures", 3))
    window = timedelta(seconds=float(ctx.cfg("denied_retry_burst", "window_seconds", 60)))
    by_agent: dict = defaultdict(list)
    for e in invoked(events):
        if e["outcome"]["status"] in FAILED:
            by_agent[e["actor"]["id"]].append(e)
    bursts: list[list[dict]] = []
    for fails in by_agent.values():
        win: deque = deque()
        current: list[dict] | None = None  # overlapping windows extend one burst
        for e in fails:
            win.append(e)
            while when(win[-1]) - when(win[0]) > window:
                win.popleft()
            if len(win) < n:
                current = None
            elif current is None:
                current = list(win)
                bursts.append(current)
            else:
                current.append(e)
    return [
        _finding("AGT-004", "1", "Burst of failed tool calls", "medium", "high",
                 f"{b[0]['actor']['id']}|{b[0]['event_id']}",
                 f"{len(b)} failed calls within {int(window.total_seconds())}s windows "
                 f"(tools: {', '.join(sorted({tool_of(e)[1] for e in b}))})", b)
        for b in bursts
    ]


def read_then_external_write(events, ctx: Context) -> list[Finding]:
    """AGT-005: in one execution, a sensitive read succeeds and then data is sent out."""
    out = []
    for (agent, ex), calls in executions(events).items():
        reads = []
        for e in calls:
            classes = ctx.tool_classes.get(tool_of(e), frozenset())
            if "sensitive_read" in classes and e["outcome"]["status"] == "success":
                reads.append(e)
            elif "external_write" in classes and reads:
                evs = reads + [e]
                out.append(_finding("AGT-005", "1", "Sensitive read followed by external write", "high", "high",
                                    f"{agent}|{ex}",
                                    f"{', '.join(tool_of(r)[1] for r in reads)} then {tool_of(e)[1]} "
                                    "in the same execution", evs,
                                    version_at(ctx.blueprints, agent, when(e))))
                break
    return out


# -- behavioral -------------------------------------------------------------------


def time_slot(bucket: str) -> tuple[int, bool]:
    """(hour of day, is weekend) in UTC: volumes are compared like for like.

    shortcut: UTC hours; add a per-agent timezone if agents follow a local working day.
    """
    t = datetime.fromisoformat(bucket)
    return t.hour, t.weekday() >= 5


def _seasonal_spike(ctx: Context, metric: str, agent: str, bucket: str, current: int,
                    warmup: int, z: float, minimum: int, per_arrival: float = 1.0) -> str | None:
    """Reason text when ``current`` is far above this agent's past buckets of the same
    hour and day type, else None. Silent until ``warmup`` such buckets exist.

    The spread never counts as tighter than counting noise: tasks arrive roughly as a
    Poisson process and each brings ``per_arrival`` units on average, so the variance
    is at least mean x per_arrival. With only a few past hours, the sample spread alone
    would make an ordinary busy hour look extreme.
    """
    slot = time_slot(bucket)
    history = [v for b, v in ctx.store.bucket_history(metric, agent, bucket) if time_slot(b) == slot]
    if len(history) < warmup:
        return None
    total = ctx.store.bucket_value(metric, agent, bucket) + current
    mu, sd = mean(history), pstdev(history)
    limit = mu + z * max(sd, sqrt(mu * per_arrival), 1.0)
    if total < minimum or total <= limit:
        return None
    day = "weekend" if slot[1] else "weekday"
    return (f"{total} {metric} in the bucket from {bucket}; usual for {day} {slot[0]:02d}:00 UTC: "
            f"mean {mu:.1f}, sd {sd:.1f} over {len(history)} buckets (threshold {limit:.1f})")


def call_rate_deviation(events, ctx: Context) -> list[Finding]:
    """AGT-006: an agent's calls in an hour far above its own same-hour history."""
    minutes = int(ctx.cfg("call_rate", "bucket_minutes", 60))
    warmup = int(ctx.cfg("call_rate", "warmup_buckets", 3))
    z = float(ctx.cfg("call_rate", "z_threshold", 3.0))
    min_calls = int(ctx.cfg("call_rate", "min_calls", 20))
    buckets: dict = defaultdict(list)
    for e in invoked(events):
        buckets[(e["actor"]["id"], bucket_start(when(e), minutes))].append(e)
    out = []
    for (agent, bucket), evs in buckets.items():
        reason = _seasonal_spike(ctx, "calls", agent, bucket, len(evs), warmup, z, min_calls,
                                 per_arrival=ctx.store.calls_per_execution(agent))
        if reason:
            out.append(_finding("AGT-006", "2", "Unusual call volume", "medium", "medium",
                                f"{agent}|{bucket}", reason, evs))
    return out


def sensitive_reads(events, tool_classes: dict, minutes: int) -> dict:
    """(agent, bucket) -> {distinct record: first event}: successful sensitive reads, keyed by
    tool and argument hash, so re-reading one record counts once."""
    out: dict = defaultdict(dict)
    for e in invoked(events):
        if e["outcome"]["status"] == "success" and "sensitive_read" in tool_classes.get(tool_of(e), ()):
            record = (*tool_of(e), e["evidence"]["arguments_sha256"])
            out[(e["actor"]["id"], bucket_start(when(e), minutes))].setdefault(record, e)
    return out


def sensitive_read_volume(events, ctx: Context) -> list[Finding]:
    """AGT-008: an agent reads far more distinct sensitive records in an hour than it
    usually does at that hour, even when every tool it uses is approved."""
    minutes = int(ctx.cfg("call_rate", "bucket_minutes", 60))
    warmup = int(ctx.cfg("call_rate", "warmup_buckets", 3))
    z = float(ctx.cfg("sensitive_reads", "z_threshold", 3.0))
    min_records = int(ctx.cfg("sensitive_reads", "min_records", 10))
    out = []
    for (agent, bucket), records in sensitive_reads(events, ctx.tool_classes, minutes).items():
        reason = _seasonal_spike(ctx, "records", agent, bucket, len(records), warmup, z, min_records)
        if reason:
            out.append(_finding("AGT-008", "1", "Unusual volume of sensitive records read", "medium", "medium",
                                f"{agent}|{bucket}", reason, list(records.values())))
    return out


def novel_tool_sequence(events, ctx: Context) -> list[Finding]:
    """AGT-007: an execution uses a tool transition this agent has never made before."""
    warmup = int(ctx.cfg("novel_sequence", "warmup_executions", 20))
    known: dict = {}
    out = []
    for (agent, ex), calls in executions(events).items():
        if agent not in known:
            known[agent] = (ctx.store.execution_count(agent) >= warmup, ctx.store.bigrams(agent))
        warmed, seen = known[agent]
        if not warmed:
            continue
        novel = [bg for bg in sequence_bigrams(calls) if bg not in seen]
        if novel:
            shown = ", ".join(f"{a.split(':')[-1]}→{b.split(':')[-1]}" for a, b in novel[:5])
            out.append(_finding("AGT-007", "1", "Never-seen tool sequence", "low", "medium",
                                f"{agent}|{ex}", f"new transition(s) for this agent: {shown}", calls))
    return out


DETECTORS = [
    unapproved_tool,
    tool_definition_drift,
    expired_delegation,
    denied_retry_burst,
    read_then_external_write,
    call_rate_deviation,
    novel_tool_sequence,
    sensitive_read_volume,
]


def baseline_updates(events, findings: list[Finding], minutes: int, tool_classes: dict | None = None):
    """What this run teaches the baselines.

    Traffic behind a medium or high finding is not learned as normal. Low findings
    (novel sequences) are: novelty is a one-time signal, and refusing to learn it
    would re-flag a rare but benign path forever.
    """
    flagged = {i for f in findings if f.severity != "low" for i in f.evidence_event_ids}
    rate = Counter()
    for e in invoked(events):
        if e["event_id"] not in flagged:
            rate[(e["actor"]["id"], bucket_start(when(e), minutes))] += 1
    reads = Counter()
    for key, records in sensitive_reads(events, tool_classes or {}, minutes).items():
        reads[key] = sum(1 for e in records.values() if e["event_id"] not in flagged)
    bigrams = Counter()
    execs = set()
    for (agent, ex), calls in executions(events).items():
        execs.add((agent, ex, calls[0]["event_time"]))
        if not any(c["event_id"] in flagged for c in calls):
            # shortcut: an execution split across two runs restarts at "^"; track last tool per execution if that matters
            for a, b in sequence_bigrams(calls):
                bigrams[(agent, a, b)] += 1
    hashes = {}
    for e in events:
        if e["event_type"] == "mcp.tools.listed":
            for tool, digest in e["tools"].items():
                hashes.setdefault((e["source"]["name"], tool), (digest, e["event_time"]))
    return rate, reads, bigrams, execs, hashes
