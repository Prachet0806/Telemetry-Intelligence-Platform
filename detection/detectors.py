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
import json
from collections import Counter, defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from math import sqrt
from statistics import mean, pstdev

from collections.abc import Set as AbstractSet
from typing import TYPE_CHECKING

from detection.blueprints import BlueprintVersion, parse_time, version_at

if TYPE_CHECKING:
    from detection.store import DetectionStore

MAX_EVIDENCE = (
    200  # cap stored evidence ids per finding; counts stay exact in the reason
)
FAILED = {"tool_error", "rpc_error"}


def finding_id(rule_id: str, key: str) -> str:
    return hashlib.sha256(f"{rule_id}|{key}".encode()).hexdigest()[:24]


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

    excluded_event_ids: frozenset[str] | None = None

    @property
    def all_evidence_ids(self) -> frozenset[str]:
        return self.excluded_event_ids or frozenset(self.evidence_event_ids)

    @property
    def total_evidence_count(self) -> int:
        return len(self.all_evidence_ids)

    @property
    def finding_id(self) -> str:
        return finding_id(self.rule_id, self.key)


@dataclass
class Context:
    blueprints: dict
    tool_classes: dict  # (server_id, tool) -> frozenset of classes
    store: DetectionStore  # read before this run's commit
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


def _finding(
    rule,
    version,
    title,
    severity,
    confidence,
    key,
    reason,
    evs,
    bp: BlueprintVersion | None = None,
):
    ids = list(dict.fromkeys(e["event_id"] for e in evs))
    return Finding(
        rule_id=rule,
        rule_version=version,
        title=title,
        severity=severity,
        confidence=confidence,
        agent_id=evs[0]["actor"]["id"],
        key=key,
        reason=reason,
        evidence_event_ids=ids[:MAX_EVIDENCE],
        excluded_event_ids=frozenset(ids),
        execution_ids=sorted({e["execution"]["execution_id"] for e in evs}),
        first_seen=min(e["event_time"] for e in evs),
        last_seen=max(e["event_time"] for e in evs),
        blueprint_version=bp.version if bp else None,
    )


def bucket_start(t: datetime, minutes: int) -> str:
    """Start of the UTC bucket of ``minutes`` that contains ``t`` (epoch-aligned)."""
    ts = int(t.timestamp())
    return datetime.fromtimestamp(ts - ts % (minutes * 60), tz=timezone.utc).isoformat()


def scope_of(e: dict) -> str:
    """The trusted container a task lives in: the agent host's session when the launcher
    set one (it spans the agent's proxies), else this proxy's own session."""
    return e["execution"].get("host_session") or e["execution"]["session_id"]


def exec_key(e: dict) -> tuple[str, str, str]:
    """(agent, scope, execution id). The execution id alone is client-supplied, so reusing
    it in another session can never merge two sessions' calls."""
    return e["actor"]["id"], scope_of(e), e["execution"]["execution_id"]


def session_level(e: dict) -> bool:
    """True when the client named no task, so only the whole session correlates its calls."""
    corr = e["execution"].get("correlation")
    return (
        corr == "session"
        if corr
        else e["execution"]["execution_id"] == e["execution"]["session_id"]
    )


def executions(events) -> dict[tuple[str, str, str], list[dict]]:
    """(agent, scope, execution_id) -> its tool calls in order."""
    out: dict = defaultdict(list)
    for e in invoked(events):
        out[exec_key(e)].append(e)
    return out


def _stub(agent: str, scope: str, ex: str, rec: dict) -> dict:
    """An earlier run's event, rebuilt from correlation state for use as evidence."""
    return {
        "event_id": rec["event_id"],
        "event_time": rec["event_time"],
        "actor": {"id": agent},
        "execution": {"execution_id": ex, "session_id": scope},
        "resource": {"server_id": rec["server"], "tool_name": rec["tool"]},
        "outcome": {"status": "success"},
    }


def _record(e: dict) -> dict:
    return {
        "event_id": e["event_id"],
        "event_time": e["event_time"],
        "server": e["resource"]["server_id"],
        "tool": e["resource"]["tool_name"],
    }


def sequence_bigrams(calls: list[dict], start: str = "^") -> list[tuple[str, str]]:
    """Tool transitions; ``start`` is the previous run's last tool when the execution continues."""
    names = [start] + [f"{s}:{t}" for s, t in map(tool_of, calls)]
    return list(zip(names, names[1:]))


def unapproved_tool(events, ctx: Context) -> list[Finding]:
    """AGT-001: a call to a tool the blueprint in force does not approve (or no blueprint)."""
    groups: dict = defaultdict(list)
    for e in invoked(events):
        bp = version_at(ctx.blueprints, e["actor"]["id"], when(e))
        server, tool = tool_of(e)
        if bp is None or not bp.allows(server, tool):
            groups[
                (
                    e["actor"]["id"],
                    server,
                    tool,
                    scope_of(e),
                    e["execution"]["execution_id"],
                    bp,
                )
            ].append(e)
    out = []
    for (agent, server, tool, scope, ex, bp), evs in groups.items():
        why = (
            f"no blueprint in force for {agent}"
            if bp is None
            else f"{server}:{tool} is not approved in blueprint v{bp.version}"
        )
        out.append(
            _finding(
                "AGT-001",
                "1",
                "Unapproved tool invoked",
                "high",
                "high",
                f"{agent}|{server}|{tool}|{scope}|{ex}",
                f"{why} ({len(evs)} call(s))",
                evs,
                bp,
            )
        )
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
            if (
                bp and tool in pins
            ):  # pinned: checked from the very first listing, never learned
                expected, why = (
                    pins[tool],
                    f"hash pinned in blueprint v{bp.version}"
                    + (f", approved by {bp.approved_by}" if bp.approved_by else ""),
                )
            else:
                first = (server, tool) not in trusted
                expected, why = (
                    trusted.setdefault((server, tool), digest),
                    "first hash seen",
                )
                if (
                    first and bp and bp.allows(server, tool)
                ):  # approved to call, but nothing vouches for its text
                    out.append(
                        _finding(
                            "AGT-002",
                            "2",
                            "Unverified tool definition",
                            "low",
                            "high",
                            f"{server}|{tool}|{digest}|unverified",
                            f"{server}:{tool} is approved in blueprint v{bp.version} but has no pinned "
                            f"definition hash; first seen as {digest[:12]} (pin it with detection.pin_tools)",
                            [e],
                            bp,
                        )
                    )
            if expected != digest:
                out.append(
                    _finding(
                        "AGT-002",
                        "2",
                        "Tool definition differs from the approved one",
                        "high",
                        "high",
                        f"{server}|{tool}|{digest}",
                        f"{server}:{tool} definition hash is {digest[:12]}, expected {expected[:12]} ({why})",
                        [e],
                        bp,
                    )
                )
    return out


def expired_delegation(events, ctx: Context) -> list[Finding]:
    """AGT-003: a call after the blueprint's delegation expired or was revoked."""
    groups: dict = defaultdict(list)
    for e in invoked(events):
        t, bp = when(e), version_at(ctx.blueprints, e["actor"]["id"], when(e))
        if bp is None:
            continue
        if bp.revoked_at and t >= bp.revoked_at:
            groups[
                (
                    e["actor"]["id"],
                    bp,
                    "revoked",
                    scope_of(e),
                    e["execution"]["execution_id"],
                )
            ].append(e)
        elif bp.delegation_expires and t >= bp.delegation_expires:
            groups[
                (
                    e["actor"]["id"],
                    bp,
                    "expired",
                    scope_of(e),
                    e["execution"]["execution_id"],
                )
            ].append(e)
    return [
        _finding(
            "AGT-003",
            "1",
            "Agent acted on expired or revoked authority",
            "high",
            "high",
            f"{agent}|{bp.version}|{state}|{scope}|{ex}",
            f"blueprint v{bp.version} delegation {state} "
            f"({(bp.revoked_at if state == 'revoked' else bp.delegation_expires).isoformat()}); "
            f"{len(evs)} call(s) after it",
            evs,
            bp,
        )
        for (agent, bp, state, scope, ex), evs in groups.items()
    ]


def failed_call_burst(events, ctx: Context) -> list[Finding]:
    """AGT-004: many failed calls (tool or protocol errors) in one agent session in a short window.

    Counted per trusted session (``scope_of``), not per agent: a busy agent's unrelated
    sessions each failing once is not probing. The launcher sets the session, not the model.

    Failures are not necessarily authorization denials: invalid arguments and broken tools
    count too. A burst that straddles two runs is still one burst (earlier failures come
    from correlation state).
    """
    n = int(ctx.cfg("failed_call_burst", "min_failures", 3))
    window = timedelta(
        seconds=float(ctx.cfg("failed_call_burst", "window_seconds", 60))
    )
    by_session: dict = defaultdict(list)
    for e in invoked(events):
        if e["outcome"]["status"] in FAILED:
            by_session[(e["actor"]["id"], scope_of(e))].append(e)
    new_ids = {e["event_id"] for fails in by_session.values() for e in fails}
    bursts: list[list[dict]] = []
    for (agent, scope), fails in by_session.items():
        since = (when(fails[0]) - window).isoformat()
        earlier = [
            _stub(agent, r["scope"], r["execution_id"], r)
            for r in ctx.store.recent_failures(agent, since)
            if r["scope"] == scope
        ]
        win: deque = deque()
        current: list[dict] | None = None  # overlapping windows extend one burst
        for e in earlier + fails:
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
        _finding(
            "AGT-004",
            "3",
            "Burst of failed tool calls",
            "medium",
            "high",
            f"{b[0]['actor']['id']}|{b[0]['event_id']}",
            f"{len(b)} failed calls (tool or protocol errors) within {int(window.total_seconds())}s windows "
            f"(tools: {', '.join(sorted({tool_of(e)[1] for e in b}))})",
            b,
        )
        for b in bursts
        if any(
            e["event_id"] in new_ids for e in b
        )  # earlier runs already reported the rest
    ]


_SESSION_NOTE = " (session-level correlation only: the client named no task)"


def read_then_external_write(events, ctx: Context) -> list[Finding]:
    """AGT-005: a successful sensitive read, then an external write.

    Same execution and the write succeeded: high. The write failed: a separate, medium
    "attempted" finding. Different executions in one scope within the correlation window
    (a task split to evade correlation): medium. Session-level correlation lowers
    confidence and says so. Reads from earlier runs come from correlation state.
    """
    window = timedelta(minutes=int(ctx.cfg("correlation", "window_minutes", 30)))
    out, done = [], set()
    batch = executions(events)
    for (agent, scope, ex), calls in batch.items():
        st = ctx.store.exec_state(agent, scope, ex)
        reads = [_stub(agent, scope, ex, r) for r in (st or {}).get("reads", [])]
        for e in calls:
            classes = ctx.tool_classes.get(tool_of(e), frozenset())
            if "sensitive_read" in classes and e["outcome"]["status"] == "success":
                reads.append(e)
            elif "external_write" in classes and reads:
                ok = e["outcome"]["status"] == "success"
                weak = session_level(e)
                note = _SESSION_NOTE if weak else ""
                out.append(
                    _finding(
                        "AGT-005",
                        "2",
                        "Sensitive read followed by external write"
                        if ok
                        else "Attempted external write after sensitive read",
                        "high" if ok else "medium",
                        "medium" if weak else "high",
                        f"{agent}|{scope}|{ex}"
                        + ("" if ok else f"|attempt|{e['event_id']}"),
                        f"{', '.join(tool_of(r)[1] for r in reads)} then {tool_of(e)[1]} "
                        f"({e['outcome']['status']}) in the same execution{note}",
                        reads + [e],
                        version_at(ctx.blueprints, agent, when(e)),
                    )
                )
                if ok:
                    done.add((agent, scope, ex))
                    break
    # Splitting one task across execution ids must not hide the chain.
    by_scope: dict = defaultdict(list)
    for key, calls in batch.items():
        by_scope[key[:2]].extend(calls)
    for (agent, scope), calls in by_scope.items():
        calls.sort(key=lambda e: e["event_time"])
        for e in calls:
            classes = ctx.tool_classes.get(tool_of(e), frozenset())
            if (
                "external_write" not in classes
                or e["outcome"]["status"] != "success"
                or exec_key(e) in done
            ):
                continue
            since = (when(e) - window).isoformat()
            ex = e["execution"]["execution_id"]
            prior = [
                c
                for c in calls
                if c["event_time"] >= since
                and c["event_time"] <= e["event_time"]
                and c["execution"]["execution_id"] != ex
                and c["outcome"]["status"] == "success"
                and "sensitive_read" in ctx.tool_classes.get(tool_of(c), frozenset())
            ]
            prior += [
                _stub(agent, scope, rex, r)
                for rex, r in ctx.store.scope_reads(agent, scope, since)
                if rex != ex
            ]
            if prior:
                out.append(
                    _finding(
                        "AGT-005",
                        "2",
                        "Sensitive read followed by external write across executions",
                        "high",
                        "medium",
                        f"{agent}|{scope}|cross|{e['event_id']}",
                        f"{len(prior)} sensitive read(s) in other executions of the same session within "
                        f"{int(window.total_seconds() // 60)} min, then {tool_of(e)[1]}",
                        prior + [e],
                        version_at(ctx.blueprints, agent, when(e)),
                    )
                )
    return out


def time_slot(bucket: str) -> tuple[int, bool]:
    """(hour of day, is weekend) in UTC: volumes are compared like for like.

    shortcut: UTC hours; add a per-agent timezone if agents follow a local working day.
    """
    t = datetime.fromisoformat(bucket)
    return t.hour, t.weekday() >= 5


def _far_above(
    total: int, history: list[int], z: float, minimum: int, per_arrival: float = 1.0
) -> tuple[str, str] | None:
    """The usual level and the limit as text when ``total`` is far above it, else None.

    The spread never counts as tighter than counting noise: tasks arrive roughly as a
    Poisson process and each brings ``per_arrival`` units on average, so the variance
    is at least mean x per_arrival. With only a few past values, the sample spread alone
    would make an ordinary busy hour look extreme.
    """
    mu, sd = mean(history), pstdev(history)
    limit = mu + z * max(sd, sqrt(mu * per_arrival), 1.0)
    if total < minimum or total <= limit:
        return None
    return f"mean {mu:.1f}, sd {sd:.1f} over {len(history)}", f"threshold {limit:.1f}"


def _seasonal_spike(
    ctx: Context,
    metric: str,
    agent: str,
    bucket: str,
    current: int,
    warmup: int,
    z: float,
    minimum: int,
    per_arrival: float = 1.0,
) -> str | None:
    """Reason text when ``current`` is far above this agent's past buckets of the same
    hour and day type, else None. Silent until ``warmup`` such buckets exist."""
    slot = time_slot(bucket)
    history = [
        v
        for b, v in ctx.store.bucket_history(metric, agent, bucket)
        if time_slot(b) == slot
    ]
    if len(history) < max(1, warmup):
        return None
    total = ctx.store.bucket_value(metric, agent, bucket) + current
    usual = _far_above(total, history, z, minimum, per_arrival)
    if not usual:
        return None
    day = "weekend" if slot[1] else "weekday"
    units = {"bulk_records": "returned records", "bulk_calls": "bulk calls"}.get(
        metric, metric
    )
    return (
        f"{total} {units} in the bucket from {bucket}; usual for {day} {slot[0]:02d}:00 UTC: "
        f"{usual[0]} buckets ({usual[1]})"
    )


def _day_spike(
    ctx: Context,
    metric: str,
    agent: str,
    bucket: str,
    volumes: dict[str, int],
    flagged: int,
    warmup: int,
    z: float,
    minimum: int,
) -> str | None:
    """Like _seasonal_spike, for the whole UTC day up to and including ``bucket``: a few
    records an hour never stand out in any one hour. ``volumes`` are this run's buckets,
    ``flagged`` the reads already reported today, which the baseline left out.

    It counts reads: a record read again in another hour, or by a later run, counts again."""
    now = datetime.fromisoformat(bucket)
    days: Counter = Counter()
    for b, v in ctx.store.bucket_history(metric, agent, bucket):
        t = datetime.fromisoformat(b)
        if t.date() <= now.date() and (t.weekday() >= 5) == (now.weekday() >= 5):
            days[t.date()] += v if t.time() <= now.time() else 0
    total = days.pop(now.date(), 0) + ctx.store.bucket_value(metric, agent, bucket)
    total += sum(v for b, v in volumes.items() if b[:10] == bucket[:10] and b <= bucket)
    if len(days) < max(1, warmup):
        return None
    usual = _far_above(total, list(days.values()), z, minimum)
    if not usual:
        return None
    what = (
        "reads of sensitive records by tasks that did nothing else"
        if metric == "lookups"
        else "reads of sensitive records"
    )
    day = "weekend" if now.weekday() >= 5 else "weekday"
    return (
        f"{total + flagged} {what} on {now.date()} by the hour from {now:%H:%M} UTC; usual for a {day} "
        f"by then: {usual[0]} days ({usual[1]})"
    )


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
        reason = _seasonal_spike(
            ctx,
            "calls",
            agent,
            bucket,
            len(evs),
            warmup,
            z,
            min_calls,
            per_arrival=ctx.store.calls_per_execution(agent),
        )
        if reason:
            out.append(
                _finding(
                    "AGT-006",
                    "2",
                    "Unusual call volume",
                    "medium",
                    "medium",
                    f"{agent}|{bucket}",
                    reason,
                    evs,
                )
            )
    return out


@dataclass
class SensitiveReads:
    events: list[dict] = field(default_factory=list)
    point_reads: dict[tuple, dict] = field(default_factory=dict)  # record -> first read
    returned_records: int = 0

    @property
    def volume(self) -> int:
        return self.returned_records + len(self.point_reads)


def used_other_tools(calls, tool_classes: dict, before: dict | None) -> bool:
    """Whether a task has called anything but sensitive reads, in this run or an earlier one."""
    return bool(before and before["other_tools"]) or any(
        "sensitive_read" not in tool_classes.get(tool_of(c), ()) for c in calls
    )


def lookup_only(events, tool_classes: dict, store) -> set[str]:
    """Events of tasks that read sensitive data and have used no other kind of tool so far.

    Harvesting looks like this, and work usually doesn't: it does something with the record.
    shortcut: a harvester that adds a harmless call to each task is not counted; the plain day
    total still covers it.
    """
    found: set[str] = set()
    for (agent, scope, ex), calls in executions(events).items():
        if session_level(calls[0]):
            continue
        before = store.exec_state(agent, scope, ex) if store else None
        if not used_other_tools(calls, tool_classes, before):
            found.update(c["event_id"] for c in calls)
    return found


def sensitive_reads(
    events, tool_classes: dict, minutes: int, lookups: AbstractSet[str] = frozenset()
) -> dict:
    """Keep point-read, bulk-record, and unmeasured bulk-call baselines independent. Point
    reads by the events in ``lookups`` are also counted on their own."""
    out: dict = defaultdict(SensitiveReads)
    for e in invoked(events):
        classes = tool_classes.get(tool_of(e), ())
        if e["outcome"]["status"] != "success" or "sensitive_read" not in classes:
            continue
        evidence = e["evidence"]
        volume = evidence.get("returned_records")
        bulk = "bulk_sensitive_read" in classes
        metric = (
            ("bulk_calls" if volume is None else "bulk_records") if bulk else "records"
        )
        metrics = [metric]
        if metric == "records" and e["event_id"] in lookups:
            metrics.append("lookups")
        for metric in metrics:
            reads = out[(metric, e["actor"]["id"], bucket_start(when(e), minutes))]
            reads.events.append(e)
            if bulk:
                reads.returned_records += 1 if volume is None else volume
            else:
                record = (*tool_of(e), evidence["arguments_sha256"])
                reads.point_reads.setdefault(record, e)
    return out


def sensitive_read_volume(events, ctx: Context) -> list[Finding]:
    """AGT-008: detect spikes in measured sensitive records or unknown-volume bulk calls, in
    one hour or, for harvesting slow enough to look normal every hour, over the day so far."""
    minutes = int(ctx.cfg("call_rate", "bucket_minutes", 60))
    warmup = int(ctx.cfg("call_rate", "warmup_buckets", 3))
    z = float(ctx.cfg("sensitive_reads", "z_threshold", 3.0))
    minimums = {
        "records": int(ctx.cfg("sensitive_reads", "min_records", 10)),
        "bulk_records": int(ctx.cfg("sensitive_reads", "min_bulk_records", 25)),
        "bulk_calls": int(ctx.cfg("sensitive_reads", "min_bulk_calls", 10)),
    }
    out = []
    found = sensitive_reads(
        events,
        ctx.tool_classes,
        minutes,
        lookup_only(events, ctx.tool_classes, ctx.store),
    )
    reported = (
        set()
    )  # (agent, day): one finding says it, the day's total would repeat it
    for (metric, agent, bucket), reads in found.items():
        if metric == "lookups":
            continue
        reason = _seasonal_spike(
            ctx, metric, agent, bucket, reads.volume, warmup, z, minimums[metric]
        )
        if reason:
            if metric == "records":
                reported.add((agent, bucket[:10]))
            measured = metric != "bulk_calls"
            out.append(
                _finding(
                    "AGT-008",
                    "4",
                    "Unusual volume of sensitive records read"
                    if measured
                    else "Unusual number of sensitive bulk calls",
                    "medium",
                    "medium",
                    f"{agent}|{bucket}"
                    if metric == "records"
                    else f"{agent}|{bucket}|{metric}",
                    reason
                    if measured
                    else f"{reason} Record cardinality was unavailable for these bulk calls.",
                    reads.events,
                )
            )
    # Lookups first: they are the clearer sign, and their evidence is only the harvest.
    hours: dict = defaultdict(dict)
    for (metric, agent, bucket), reads in found.items():
        hours[(metric, agent)][bucket] = reads.volume
    day_minimums = {
        "lookups": minimums["records"],
        "records": int(ctx.cfg("sensitive_reads", "min_day_records", 20)),
    }
    for metric, minimum in day_minimums.items():
        # Latest hour first, so one finding holds everything this run saw of the day.
        for _, agent, bucket in sorted(
            (k for k in found if k[0] == metric), reverse=True
        ):
            day = bucket[:10]
            if (agent, day) in reported:
                continue
            volumes = hours[(metric, agent)]
            key = f"{agent}|{day}|{metric}|day"
            flagged = ctx.store.evidence_count(finding_id("AGT-008", key))
            reason = _day_spike(
                *(ctx, metric, agent, bucket, volumes, flagged, warmup, z, minimum)
            )
            if reason:
                reported.add((agent, day))
                seen = [
                    found[(metric, agent, b)]
                    for b in sorted(volumes)
                    if b[:10] == day and b <= bucket
                ]
                finding = _finding(
                    "AGT-008",
                    "4",
                    "Unusual volume of sensitive records read over the day",
                    "medium",
                    "medium",
                    key,
                    reason,
                    [e for reads in seen for e in reads.events],
                )
                # One event per record and hour, so a loop can't use up the evidence list and
                # hide what comes later in the day. None of the events is learned.
                finding.evidence_event_ids = [
                    e["event_id"] for reads in seen for e in reads.point_reads.values()
                ][:MAX_EVIDENCE]
                out.append(finding)
    return out


def novel_tool_sequence(events, ctx: Context) -> list[Finding]:
    """AGT-007: an execution uses a tool transition this agent has never made before."""
    warmup = int(ctx.cfg("novel_sequence", "warmup_executions", 20))
    known: dict = {}
    out = []
    for (agent, scope, ex), calls in executions(events).items():
        if session_level(calls[0]):
            continue  # without task context a "sequence" would mix unrelated tasks
        if agent not in known:
            known[agent] = (
                ctx.store.execution_count(agent) >= warmup,
                ctx.store.bigrams(agent),
            )
        warmed, seen = known[agent]
        if not warmed:
            continue
        prev = (ctx.store.exec_state(agent, scope, ex) or {}).get("last_tool") or "^"
        novel = [bg for bg in sequence_bigrams(calls, prev) if bg not in seen]
        if novel:
            shown = ", ".join(
                f"{a.split(':')[-1]}→{b.split(':')[-1]}" for a, b in novel[:5]
            )
            out.append(
                _finding(
                    "AGT-007",
                    "1",
                    "Never-seen tool sequence",
                    "low",
                    "medium",
                    f"{agent}|{scope}|{ex}",
                    f"new transition(s) for this agent: {shown}",
                    calls,
                )
            )
    return out


DETECTORS = [
    unapproved_tool,
    tool_definition_drift,
    expired_delegation,
    failed_call_burst,
    read_then_external_write,
    call_rate_deviation,
    novel_tool_sequence,
    sensitive_read_volume,
]


def baseline_updates(
    events,
    findings: list[Finding],
    minutes: int,
    tool_classes: dict | None = None,
    store=None,
    state_hours: int = 24,
):
    """What this run teaches the baselines, and the correlation state the next run resumes from.

    Traffic behind a medium or high finding is not learned as normal. Low findings
    (novel sequences) are: novelty is a one-time signal, and refusing to learn it
    would re-flag a rare but benign path forever. Correlation state (last tool, earlier
    sensitive reads, recent failures) is kept for every execution regardless.
    """
    tool_classes = tool_classes or {}
    flagged = {i for f in findings if f.severity != "low" for i in f.all_evidence_ids}
    rate: Counter = Counter()
    for e in invoked(events):
        if e["event_id"] not in flagged:
            rate[(e["actor"]["id"], bucket_start(when(e), minutes))] += 1
    reads: Counter = Counter()
    clean = (e for e in events if e["event_id"] not in flagged)
    lookups = lookup_only(events, tool_classes, store)
    for key, volume in sensitive_reads(clean, tool_classes, minutes, lookups).items():
        reads[key] = volume.volume
    for key in rate:  # an hour with work but no lookups is a measured zero
        reads.setdefault(("lookups", *key), 0)
    bigrams: Counter = Counter()
    execs: set = set()
    exec_rows: list = []
    for (agent, scope, ex), calls in executions(events).items():
        st = store.exec_state(agent, scope, ex) if store else None
        clean_execution = not any(c["event_id"] in flagged for c in calls)
        if clean_execution:
            execs.add((agent, f"{scope}|{ex}", calls[0]["event_time"]))
        if not session_level(calls[0]) and clean_execution:
            for a, b in sequence_bigrams(calls, (st or {}).get("last_tool") or "^"):
                bigrams[(agent, a, b)] += 1
        kept = (st or {}).get("reads", []) + [
            _record(c)
            for c in calls
            if c["outcome"]["status"] == "success"
            and "sensitive_read" in tool_classes.get(tool_of(c), ())
        ]
        last = calls[-1]
        exec_rows.append(
            (
                agent,
                scope,
                ex,
                "{}:{}".format(*tool_of(last)) if clean_execution else "",
                last["event_time"],
                json.dumps(kept[-50:]),
                int(used_other_tools(calls, tool_classes, st)),
            )
        )
    failures = [
        (
            e["event_id"],
            e["actor"]["id"],
            e["event_time"],
            *tool_of(e),
            scope_of(e),
            e["execution"]["execution_id"],
        )
        for e in invoked(events)
        if e["outcome"]["status"] in FAILED
    ]
    times = [when(e) for e in invoked(events)]
    expire = (max(times) - timedelta(hours=state_hours)).isoformat() if times else None
    hashes: dict = {}
    for e in events:
        if e["event_type"] == "mcp.tools.listed":
            for tool, digest in e["tools"].items():
                hashes.setdefault(
                    (e["source"]["name"], tool), (digest, e["event_time"])
                )
    state = {"executions": exec_rows, "failures": failures, "expire_before": expire}
    return rate, reads, bigrams, execs, hashes, state
