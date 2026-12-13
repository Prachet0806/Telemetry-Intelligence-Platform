# Agent detection catalogue

Detectors run over `agent-1.0` events from the MCP proxy (`python -m detection.run`).
Code: `detection/detectors.py`. Thresholds: `config/agent_detection.yaml`.
Inputs: blueprints (`blueprints/*.yaml`, judged at each event's time) and tool
classes (`config/tool_classes.yaml`).

| Rule | Title | Type | Severity | Fires when |
|---|---|---|---|---|
| AGT-001 | Unapproved tool invoked | deterministic | high | The blueprint version in force does not approve the server:tool, or the agent has no blueprint |
| AGT-002 | Tool definition changed after first use | deterministic | high | A tool's name + description + input-schema hash differs from the first hash seen for it |
| AGT-003 | Agent acted on expired or revoked authority | deterministic | high | A call at or after the blueprint version's `delegation_expires` or `revoked_at` |
| AGT-004 | Burst of failed tool calls | deterministic | medium | ≥ `min_failures` failed calls (tool or protocol error) by one agent within `window_seconds` |
| AGT-005 | Sensitive read followed by external write | deterministic | high | In one execution, a successful `sensitive_read` tool and then an `external_write` tool |
| AGT-006 | Unusual call volume | behavioral | medium | Calls in a time bucket ≥ `min_calls` and above mean + z·max(sd, 1) of the agent's past buckets, after `warmup_buckets` |
| AGT-007 | Never-seen tool sequence | behavioral | low | An execution contains a tool transition the agent never made before, after `warmup_executions` |

## Threats covered

| Rule | OWASP Top 10 for LLM Apps (2025) | OWASP Agentic AI threats | MITRE ATLAS |
|---|---|---|---|
| AGT-001 | LLM06 Excessive Agency | Tool Misuse, Privilege Compromise | AML.T0053 LLM Plugin Compromise |
| AGT-002 | LLM03 Supply Chain | Tool Misuse (tool poisoning, "rug pull") | AML.T0010 ML Supply Chain Compromise |
| AGT-003 | LLM06 Excessive Agency | Privilege Compromise | — |
| AGT-004 | LLM06 Excessive Agency | Tool Misuse (probing) | — |
| AGT-005 | LLM01 Prompt Injection, LLM02 Sensitive Information Disclosure | Intent Breaking & Goal Manipulation | AML.T0051 LLM Prompt Injection, AML.T0057 LLM Data Leakage |
| AGT-006 | LLM10 Unbounded Consumption | Resource Overload | AML.T0029 Denial of ML Service |
| AGT-007 | LLM06 Excessive Agency | Misaligned & Deceptive Behaviors | — |

Framework IDs follow the published versions current at the time of writing;
check them against the latest releases before quoting externally.

## Design rules

- **Blueprint version at event time.** History is judged by the rules in force when
  it happened, never by today's blueprint.
- **First tool hash is trusted.** A changed definition stays a finding until a human
  re-approves it; it is never silently accepted as the new normal.
- **Behavioral rules wait for warm-up**, and flagged traffic is not learned into
  baselines, so an attack does not teach the detector that it is normal.
- **Anomalies never authorize.** Behavioral findings are `medium` confidence at most;
  authorization comes only from the blueprint.
- **Idempotent.** Each event is evaluated once; a finding seen again in a later run
  is merged into the same finding (stable id = rule + key), not duplicated.

## Known limits

- Bursts (AGT-004) and read→write chains (AGT-005) are evaluated within one
  detection run; a chain split across two runs is missed.
- Rate baselines count only active buckets, so idle hours do not lower the mean,
  and they ignore time of day: an unusually busy morning can cross the threshold
  (one such false alarm in `docs/eval-results.md`).
- Approved-tool harvesting at normal volume (the `slow_harvest` scenario) is not
  detected; it needs per-resource baselines.
- Tool definitions are trusted on first use; pinning approved hashes in the
  blueprint is a later step.
