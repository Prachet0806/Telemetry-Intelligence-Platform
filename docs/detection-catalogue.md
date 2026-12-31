# Detection catalogue

## Agent rules

`python -m detection.run` runs these over the proxy's events. Code: `detection/detectors.py`. Thresholds:
`config/agent_detection.yaml`. Setup: [agent security](agent-security.md).

| Rule | Title | Severity | Fires when |
|---|---|---|---|
| AGT-001 | Unapproved tool invoked | high | The blueprint version in force does not approve the server:tool, or the agent has no blueprint |
| AGT-002 | Tool definition differs from the approved one | high | A tool's definition hash (name, description, schemas, annotations) differs from the one pinned in the blueprint or, if unpinned, the first one seen. An approved tool with no pin is reported once, low, as *unverified* |
| AGT-003 | Agent acted on expired or revoked authority | high | A call at or after the version's `delegation_expires` or `revoked_at` |
| AGT-004 | Burst of failed tool calls | medium | ≥ `min_failures` failed calls in one session within `window_seconds`. Failures are tool or protocol errors, not necessarily denials |
| AGT-005 | Sensitive read followed by external write | high | A successful `sensitive_read`, then a successful `external_write`: in the same execution (high confidence), or another execution of the session within `correlation.window_minutes` (medium). A failed write is a separate medium "attempted" finding |
| AGT-006 | Unusual call volume | medium | Calls in an hour ≥ `min_calls` and above mean + z·max(sd, √(mean·calls per execution), 1) for the same hour and day type |
| AGT-007 | Never-seen tool sequence | low | An execution contains a tool transition the agent never made before, after `warmup_executions` |
| AGT-008 | Unusual volume of sensitive records read | medium | In an hour, distinct point reads (≥ `min_records`), rows from bulk tools (≥ `min_bulk_records`, 25), or bulk calls of unknown size (≥ `min_bulk_calls`, 10) above mean + z·max(sd, √mean, 1). Also the UTC day so far against the same part of earlier days: point reads by tasks that have done nothing else (≥ `min_records`), and all point reads (≥ `min_day_records`). One finding per agent and day, updated as the day goes on |

AGT-001 to 005 are deterministic. AGT-006 to 008 compare an agent with its own history, and their confidence is never
above medium. Bulk rows are counted as returned, repeats included. AGT-008's day total counts reads, not different
records: a record read again in another hour, or by a later detection run, counts again.

## Cloud rules

`python -m cloud_detection.run` runs these over the CloudTrail events the pipeline stored. Code: `cloud_detection/`.
Settings: `config/cloud_detection.yaml`. They read raw CloudTrail fields, not the cloud track's risk label, and ignore
refused calls except in CLD-004.

| Rule | Title | Severity | Fires when |
|---|---|---|---|
| CLD-001 | One AWS call touched many resources | medium | A call lists more than `high_resource_count` resources. The limit is provisional |
| CLD-002 | IAM changed by an agent's role or session, or by an AWS service | high; medium for a service | A role bound to an agent, any role in an agent's proven session, an AWS service or a service-linked role makes one of the [listed IAM writes](contracts.md#6-bindings-and-cld-004) |
| CLD-003 | Full or IAM-wide admin rights granted | high | Anyone attaches `AdministratorAccess` or `IAMFullAccess`, or writes a policy allowing every action, or every IAM action, on everything, or everything except a few exclusions |
| CLD-004 | Agent role used in a way that was not approved | high; medium for `unmapped_at_expiry` | One per session, reason and UTC day: `role_not_bound`, `session_name_mismatch`, `missing_source_identity`, `unmapped_at_expiry` |

- CLD-002 covers calls that give or widen access. Detaching or deleting policies, roles and users is not reported.
- CLD-003 does not see admin rights built from several narrower policies, or a customer-managed policy attached after
  it was written.
- CLD-004 is withdrawn, not deleted, when later evidence explains the session.

## Evidence per rule

Where each rule has caught an attack it targets. Live means [real Claude sessions](real-agent-results.md); scripted
means the [simulated week](eval-results.md).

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

The cloud rules have not been measured on real traffic yet.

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

Check the framework IDs against the latest releases before quoting them.

## How the rules behave

- **Changed tools stay flagged** until a person approves the new definition.
- **Flagged traffic is not learned.** Events behind a medium or high finding stay out of the baselines, so an attack
  can't teach the detector that it is normal. Each run records how many calls it learned and excluded, and why.
- **Findings merge.** One seen again in a later run is the same finding (stable id = rule + key). An incident's
  confidence is the lowest among findings at its current severity.
- **Executions can't be merged across sessions.** An execution is agent + session + execution id. The session is the
  launcher's (`--host-session`), else the proxy's own.
- **State carries between runs** for `correlation.state_hours`: failures, sensitive reads and each execution's last
  tool, so a pattern split across two runs is still seen whole.

## Known limits

- AGT-005 and AGT-008 only see tools classified in `config/tool_classes.yaml`.
- An unpinned tool is trusted on first use, so a server already poisoned by then is missed.
- Volume baselines count only active hours, use UTC, and need `warmup_buckets` past hours of the same slot.
- AGT-004 misses probing spread over many sessions. Without `--host-session`, each server's proxy counts separately.
- AGT-007 needs the client to name its tasks. Claude Code doesn't.
- AGT-008 catches a slow harvest by tasks that read records and do nothing else. If each task also makes a harmless
  call, or the client names no tasks, only the day's total is left: on simulated traffic, 4 extra records an hour for
  a working day stood out on 89% of days, and 3 on 48%. Under 10 records a day this way is not reported, and is
  learned as normal. The count starts from zero after an upgrade.
- Baselines can be reset, not rolled back.
- A false positive stays closed even if the same behaviour returns.
