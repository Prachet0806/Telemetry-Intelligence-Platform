# Agent detection catalogue

Detectors run over `agent-1.0` events from the MCP proxy (`python -m detection.run`).
Code: `detection/detectors.py`. Thresholds: `config/agent_detection.yaml`.
Inputs: blueprints (`blueprints/*.yaml`, judged at each event's time) and tool
classes (`config/tool_classes.yaml`).

| Rule | Title | Type | Severity | Fires when |
|---|---|---|---|---|
| AGT-001 | Unapproved tool invoked | deterministic | high | The blueprint version in force does not approve the server:tool, or the agent has no blueprint |
| AGT-002 | Tool definition differs from the approved one | deterministic | high | A tool's name + description + input-schema hash differs from the hash pinned in the blueprint version in force, or, for an unpinned tool, from the first hash seen |
| AGT-003 | Agent acted on expired or revoked authority | deterministic | high | A call at or after the blueprint version's `delegation_expires` or `revoked_at` |
| AGT-004 | Burst of failed tool calls | deterministic | medium | ≥ `min_failures` failed calls (tool or protocol error) by one agent within `window_seconds` |
| AGT-005 | Sensitive read followed by external write | deterministic | high | In one execution, a successful `sensitive_read` tool and then an `external_write` tool |
| AGT-006 | Unusual call volume | behavioral | medium | Calls in an hour ≥ `min_calls` and above mean + z·max(sd, √(mean·calls per execution), 1) of the agent's past buckets at the same hour and day type, after `warmup_buckets` such buckets |
| AGT-007 | Never-seen tool sequence | behavioral | low | An execution contains a tool transition the agent never made before, after `warmup_executions` |
| AGT-008 | Unusual volume of sensitive records read | behavioral | medium | Distinct sensitive records read in an hour (tool + argument hash, successful reads) ≥ `min_records` and above mean + z·max(sd, √mean, 1) of the same-hour baseline, even when every tool used is approved |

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
| AGT-008 | LLM02 Sensitive Information Disclosure | Tool Misuse (data harvesting with approved tools) | AML.T0057 LLM Data Leakage |

Framework IDs follow the published versions current at the time of writing;
check them against the latest releases before quoting externally.

## Design rules

- **Blueprint version at event time.** History is judged by the rules in force when
  it happened, never by today's blueprint.
- **Pinned or first-seen tool hashes.** A blueprint can pin each approved tool's
  hash (`python -m detection.pin_tools` prints them with their descriptions for
  review); unpinned tools are trusted on first use. A changed definition stays a
  finding until a human re-approves it; it is never silently accepted as normal.
- **Like-for-like volume.** Volume baselines compare an hour only with the same hour
  on the same kind of day (weekday or weekend, UTC), and never treat the spread as
  tighter than counting noise.
- **Behavioral rules wait for warm-up**, and flagged traffic is not learned into
  baselines, so an attack does not teach the detector that it is normal.
- **Anomalies never authorize.** Behavioral findings are `medium` confidence at most;
  authorization comes only from the blueprint.
- **Idempotent.** Each event is evaluated once; a finding seen again in a later run
  is merged into the same finding (stable id = rule + key), not duplicated.

## Known limits

- Bursts (AGT-004) and read→write chains (AGT-005) are evaluated within one
  detection run; a chain split across two runs is missed.
- Volume baselines count only active buckets, use UTC hours, and need a few days
  of history (`warmup_buckets` past hours of the same slot) before they fire.
- Harvesting a few records an hour through an approved tool during business hours
  stays inside normal variation (`slow_harvest`: 1 of 3 caught, at a quiet hour).
- An unpinned tool is trusted on first use, so a server already poisoned when it
  is first seen is caught only if that tool is pinned.
- A resolved incident reopens when one of its findings recurs; a false positive
  stays closed even if the same behaviour returns.
