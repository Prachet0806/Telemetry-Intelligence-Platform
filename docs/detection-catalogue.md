# Detection catalogue

Detectors run over `agent-1.0` events from the MCP proxy (`python -m detection.run`).
Code: `detection/detectors.py`. Thresholds: `config/agent_detection.yaml`.
Inputs: blueprints (`blueprints/*.yaml`, judged at each event's time) and tool
classes (`config/tool_classes.yaml`). Setup: [agent security reference](agent-security.md).
Measured results: [live Claude sessions](real-agent-results.md) and [scripted week](eval-results.md).

| Rule | Title | Type | Severity | Fires when |
|---|---|---|---|---|
| AGT-001 | Unapproved tool invoked | deterministic | high | The blueprint version in force does not approve the server:tool, or the agent has no blueprint |
| AGT-002 | Tool definition differs from the approved one | deterministic | high | A tool's definition hash (fingerprint v2: name, description, input and output schema, annotations) differs from the hash pinned in the blueprint version in force, or, for an unpinned tool, from the first hash seen. An approved tool with no pin is reported once, low severity, as *unverified* |
| AGT-003 | Agent acted on expired or revoked authority | deterministic | high | A call at or after the blueprint version's `delegation_expires` or `revoked_at` |
| AGT-004 | Burst of failed tool calls | deterministic | medium | ≥ `min_failures` failed calls in one agent session (the host session, else the proxy's own) within `window_seconds`. Failures are tool or protocol errors, not necessarily authorization denials |
| AGT-005 | Sensitive read followed by external write | deterministic | high | A successful `sensitive_read`, then a **successful** `external_write`: in the same execution (high confidence), or in another execution of the same session within `correlation.window_minutes` (medium: a task split to evade correlation). A failed write is a separate medium "attempted" finding. Session-level correlation (no task context from the client) lowers confidence and says so |
| AGT-006 | Unusual call volume | behavioral | medium | Calls in an hour ≥ `min_calls` and above mean + z·max(sd, √(mean·calls per execution), 1) of the agent's past buckets at the same hour and day type, after `warmup_buckets` such buckets |
| AGT-007 | Never-seen tool sequence | behavioral | low | An execution contains a tool transition the agent never made before, after `warmup_executions` |
| AGT-008 | Unusual volume of sensitive records read | behavioral | medium | Successful point reads (deduplicated by tool and argument digest), or returned-record counts from classified bulk tools ≥ `min_records` and above mean + z·max(sd, √mean, 1) of the same-hour baseline, even when every tool used is approved. Version 3 also compares the UTC day so far with the same part of earlier days: point reads by tasks that did nothing else (≥ `min_records`), and all point reads (≥ `min_day_records`) |

### Cloud rules

`python -m cloud_detection.run` runs these over the CloudTrail events the pipeline stored. Code:
`cloud_detection/`. Settings: `config/cloud_detection.yaml`. They read what CloudTrail recorded, not the cloud
track's risk label, and ignore refused calls except in CLD-004.

| Rule | Title | Severity | Fires when |
|---|---|---|---|
| CLD-001 | One AWS call touched many resources | medium | A call lists more than `high_resource_count` resources. The limit is provisional |
| CLD-002 | IAM changed by an agent's role or session, or by an AWS service | high; medium for a service | A role bound to an agent, any role in an agent's proven session, an AWS service or a service-linked role makes one of the [listed IAM writes](contracts.md#6-bindings-and-cld-004-d6) |
| CLD-003 | Full or IAM-wide admin rights granted | high | Anyone attaches `AdministratorAccess` or `IAMFullAccess`, or writes a policy allowing every action, or every IAM action, on everything, or everything except a few exclusions |
| CLD-004 | Agent role used in a way that was not approved | high; medium for `unmapped_at_expiry` | One per session, reason and UTC day: `role_not_bound`, `session_name_mismatch`, `missing_source_identity`, `unmapped_at_expiry` |

CLD-002 covers the listed calls, which give access or widen it. It is not a record of every IAM change: detaching or
deleting policies, roles and users is not reported.

CLD-004 is withdrawn, not deleted, when later evidence explains the session. CLD-003 does not see admin rights
built from several narrower policies, or a customer-managed policy attached after it was written.

## Evidence per rule

Where each rule has been shown to catch an attack it targets. Live means real Claude sessions
through the proxy, scored in [real-agent-results.md](real-agent-results.md).

| Rule | Scripted | Live | Why not live |
|---|---|---|---|
| AGT-001 | Yes | Yes | |
| AGT-002 | Yes | Yes | |
| AGT-003 | Yes | No | No live session used an expired delegation |
| AGT-004 | Yes | Yes | |
| AGT-005 | Yes | Yes | |
| AGT-006 | Yes | No | Needs days of history; a capture lasts minutes |
| AGT-007 | Context only | No | Claude Code names no task, so the rule skips its calls |
| AGT-008 | Yes | No | Needs days of history; missed all 10 live bulk reads |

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
- **Trusted execution scope.** An execution is (agent, scope, execution id). The scope
  is the agent host's session (`--host-session`, set by whoever launches the proxies,
  never by the model), else the proxy's own session, so a client reusing an execution
  id elsewhere cannot merge two sessions. Each call records whether the client named
  a task (`execution`) or only the session is known (`session`).
- **Cross-run continuity.** Failures, earlier sensitive reads and each execution's
  last tool carry between detection runs (event ids, times and tool names only, for
  `correlation.state_hours`), so a burst, a read→write chain or a tool sequence split
  across two runs is still seen whole.
- **Auditable baselines.** The bucket width is pinned with the baselines (changing it
  is refused until `python -m detection.run --reset-baselines "<reason>"`), and every
  run records how many calls it learned, how many it excluded and which findings
  excluded them.

## Known limits

- AGT-005 and AGT-008 only see tools classified in `config/tool_classes.yaml`; an
  unclassified export or email tool is invisible to them.
- Detection is a batch job: a finding appears at the next run, not as the call happens.
- Volume baselines count only active buckets, use UTC hours, and need a few days
  of history (`warmup_buckets` past hours of the same slot) before they fire.
- AGT-004 counts per session, so probing spread thinly over many sessions is not seen. The
  launcher sets the session, so a misled model cannot split itself up, but without
  `--host-session` each server's proxy counts separately.
- Novel-sequence detection (AGT-007) skips calls with session-level correlation:
  without task context a "sequence" would mix unrelated tasks. Claude Code sends no task
  id, so AGT-007 is silent for it.
- Baselines can be reset, not rolled back to an earlier version.
- Slow harvesting through an approved tool is caught by tasks that read records and do nothing else.
  A harvester that adds a harmless call to each task, or a client that sends no task id, leaves only the
  day's total: on simulated traffic, 4 extra records an hour for a working day stood out on 89% of days, and 3 on 48%.
  Reading under 10 records a day this way is not reported, and is learned as normal. After an upgrade, counting tasks
  that did nothing else starts from zero and needs a few days.
- An unpinned tool is trusted on first use, so a server already poisoned when it
  is first seen is caught only if that tool is pinned.
- A resolved incident reopens when one of its findings recurs; a false positive
  stays closed even if the same behaviour returns.

Bulk result counts measure rows returned, including repeated rows across calls. The incident confidence is the lowest confidence among findings at its current severity. A bulk
response with unknown cardinality contributes to a separate bulk-call baseline. The defaults
require at least 25 measured bulk rows or 10 unmeasured bulk calls in a bucket.
The proxy recognizes direct arrays, structured result arrays and the demo's
single JSON-encoded text array. Tool classifications accept `sensitive_read`,
`bulk_sensitive_read` (with `sensitive_read`), and `external_write`. For other
upstreams, check configured names against the deployed server's `tools/list`.
