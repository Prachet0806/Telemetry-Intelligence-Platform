# Agent security reference

How to put TIP in front of an agent, what it records, and how findings become
incidents. What each rule does is in the [detection catalogue](detection-catalogue.md);
what TIP can and cannot see is in the [threat model](threat-model.md).

## 1. Run the proxy

One proxy process sits between one configured agent identity and one MCP server.
The stdio relay preserves the byte stream. The HTTP relay enforces transport limits.
If observation fails, the relay can still forward the traffic.

```bash
# stdio: the proxy starts the server. Register this command as the MCP server in your agent.
python -m ingestion.mcp_proxy --server-id customer-db --agent-id support-agent-01 \
  -- python demo/mcp_servers/customer_db.py

# Streamable HTTP (JSON and SSE): point the agent at http://127.0.0.1:8765 instead of the server
python -m ingestion.mcp_proxy --server-id crm --agent-id support-agent-01 \
  --http-upstream https://crm.example/mcp --listen 127.0.0.1:8765
```

| Setting | Purpose |
|---|---|
| `--server-id` | Required. Stable name of the server, as used in blueprints and tool classes |
| `--agent-id` / `TIP_AGENT_ID` | Required. Identity comes from whoever deploys the proxy, never from the client, so a rogue agent cannot claim an approved agent's blueprint. The client's own name is kept only as `actor.client_name` |
| `--host-session` / `TIP_HOST_SESSION` | For stdio, one ID shared by all of an agent session's proxies, set by whatever launches them (never the model). Lets a task that spans servers correlate, and stops an execution id reused in another session from merging with this one. 2 to 64 letters, digits or `_+=,.@-`, so AWS accepts the same value; the proxy won't start otherwise. An HTTP proxy stamps it on every client session, so leave it unset on one shared between launches |
| `--log` / `TIP_AGENT_EVENTS` | Where events go. Default `data/agent_events/`, one file per day. Several proxies can share it |
| `--max-message-bytes` / `TIP_MAX_MESSAGE_BYTES` | Default 16 MiB, with a valid range of 1 byte to 64 MiB. Larger messages are relayed in chunks but not parsed, and logged as `proxy.message.oversize`. Oversized HTTP requests get a 413 |
| `TIP_EVIDENCE_KEY`, `TIP_EVIDENCE_KEY_ID` | Required in production. The key protects argument and result digests with HMAC-SHA256 and the ID identifies the version |
| `TIP_LOG_KEY`, `TIP_LOG_KEY_ID` | Required in production. Keys the log's hash chain. Detection needs every key that signed a retained log. Give each agent [its own](#one-key-per-agent) |

The proxy, OTLP importer, and detection read these settings from the process environment.
Use the same `TIP_TOOL_CLASSES_PATH` on the proxy and detector to override the bundled classes.
For local demos and evaluations, explicitly set `APP_ENV=development`.

The HTTP listener binds to IPv4 loopback. For remote clients, put an authenticated
gateway on the same host, terminate TLS there, and assign each gateway route to the
proxy for the authenticated agent identity. Preserve MCP session and protocol headers.
The local listener rejects browser Origin headers. A gateway serving browser clients
must authenticate the caller and validate the origin before removing that header.
Remote upstream URLs require HTTPS in production. HTTP request bodies require
`Content-Length` and the proxy returns 501 for transfer-encoded requests.

The upstream MCP session ID selects an independent observer for each initialized
session. Clients send it on subsequent requests and reinitialize after expiry,
deletion, or a proxy restart. Requests to a server without sessions share the proxy's own
session ID, so run one proxy per agent session.
The relay caps HTTP concurrency at 32 connections and tracks up to 128 sessions with
a one-hour idle timeout. Each observer keeps up to 256 pending requests for five
minutes. Timed-out calls and calls whose responses could not be observed have
explicit outcomes.

### One key per agent

With one shared log key, any proxy host can write events in another agent's name. Give each agent its own
key and list it in `config/log_keys.yaml`:

```yaml
schema_version: 1
keys:
  support-2026a: {agent_id: support-agent-01, status: active}
```

1. Set `TIP_LOG_KEY_ID` and `TIP_LOG_KEY` on that agent's proxies only. Their events go to
   `data/agent_events/support-2026a/`. A proxy started for another agent refuses the key.
2. On the detection host, add the secret to `TIP_PREVIOUS_LOG_KEYS`, a JSON map of key ID to secret.
3. Deploy the same `log_keys.yaml` to both. Secrets never go in it.

Only these keys can prove which agent a host session belongs to, which linking to AWS activity will need.
Logs signed with a shared key are still analysed. A file in which a key claims another agent is set aside
as an integrity problem.

**Replacing a key:** add the new key as `active`, move the proxies to it, then retire the old one on the
detection host:

```bash
python -m ingestion.log_keys retire support-2026a "rotation"
```

This records where each of its files ends in `config/log_key_retirements/`. Commit that file, then set the
key's status to `retired`. Anything signed with it later is reported and not used. Keep its secret in
`TIP_PREVIOUS_LOG_KEYS` until its logs and sessions expire.

**After a compromise:** also edit the record's `line_count` and `last_link` back to the last line you trust
in each file, and remove files you don't trust at all. The next run drops the sessions proven after that point.
Findings already made from those lines stay.

### Key rotation and recovery

Use independent secrets for the log and evidence keys. Rotate a shared log key at a daily shard
boundary after stopping the old writers, or archive the current JSONL and chain together and start a
new file. Reusing an existing file with a different active log key is refused.
Configure `TIP_PREVIOUS_LOG_KEYS` as a secret JSON map of historical IDs to keys
until their final shards expire. When rotating the evidence key and ID, put the old
ID in the comma-separated `TIP_PREVIOUS_EVIDENCE_KEY_IDS` while its logs are retained.

Use `python -m ingestion.agent_events verify <path>` to verify a restored
log-and-chain pair. When a file fails verification, detection skips that file, analyses the
others, queues one high alert, writes a row to `agent_integrity_incidents` and exits with
failure on every run until the file is dealt with. Restore the pair from a trusted backup, or
keep it elsewhere as evidence and record that with
`python -m detection.run --acknowledge-missing FILE REASON`.

If a proxy is killed while writing, its unfinished lines are moved to `<file>.torn-<time>` before
the next write or detection run, and the log carries on. That is a warning, not an incident.
Those lines are never analysed. Delete the file once you have looked at it.
Historical chains need their original log key. Keep unkeyed development logs
separate from production logs.

## 2. What gets recorded

Events use the `agent-1.0` schema (`ingestion/agent_events.py`):

| Event | When | Key fields |
|---|---|---|
| `mcp.tools.listed` | `tools/list` response | One fingerprint per tool: SHA-256 of name, description, input schema, output schema and annotations |
| `agent.tool.invoked` | `tools/call` round trip | Tool, outcome (`success`, `tool_error`, `rpc_error`, `no_response`, `timeout`, `unobserved`), duration, argument and result digests, and record counts for declared bulk tools with supported result shapes |
| `proxy.message.oversize` | Message over the limit | Direction, size, limit |
| Trace spans | Imported, see below | Stable operation category as the span name and allow-listed attributes |

Prompts, tool arguments and tool results are never stored.

**Executions.** A call's execution id is its `params._meta.executionId`, else its W3C
trace id, else the proxy session. Each event records whether the client named a task
(`execution`) or only the session is known (`session`); the second lowers confidence.

**Integrity.** Appends are locked across processes, and every daily file has a
`.chain` file beside it that links each line to the one before. Detection verifies the
chain on every run. To check it by hand:

```bash
python -m ingestion.agent_events verify
```

**Traces.** If the agent sends W3C trace context (`params._meta.traceparent` or the HTTP
`traceparent` header), tool calls record the trace id. Import the agent's own
OpenTelemetry spans (OTLP/JSON, as the Collector's file exporter writes them) to see model
calls, cloud API calls and tool calls on one timeline:

```bash
python -m ingestion.otel_import --file traces.jsonl --agent-id support-agent-01
```

Only model, token-count, cloud-service and similar attributes are kept, never prompt or
completion text. Spans are context; no detector reads them.

## 3. Declare what the agent may do

**Blueprints** (`blueprints/<agent>.yaml`) list the approved tools. They are exported
from the IAM governance system; TIP only reads them. An agent without one has every call
flagged as unapproved.

```yaml
schema_version: 1
agent_id: support-agent-01
owner: support-team-lead
versions:                       # add versions, never edit one in place
  - version: 1
    effective_from: "2026-01-01T00:00:00Z"       # quoted, with a timezone
    delegation_expires: "2027-06-30T00:00:00Z"   # optional
    revoked_at: null                             # optional
    approved_tools:
      customer-db: [get_customer, search_customers]
    approval: {by: security-review@governance, at: "2026-01-01T00:00:00Z"}   # required with pins
    tool_hashes:                                 # optional, recommended
      customer-db:
        get_customer: <64-hex fingerprint>
```

Each event is judged by the version in force at its own time. Invalid files stop the run.

**AWS roles** (schema version 2, provisional). To link an agent to what it does in AWS, add the roles
it may use to a version. `exclusive` and `role_use` have no default, `approval` is required, and the agent
needs [its own log key](#one-key-per-agent):

```yaml
    cloud_principals:
      - role_arn: arn:aws:iam::111122223333:role/agents/support-agent
        exclusive: true      # only this agent may use the role
        role_use: initial    # assumed by the launcher; chained: assumed from another role
```

This approves nothing in AWS: it tells TIP which use to expect. The launcher must also set the session
name and SourceIdentity ([deployer guide](aws-deployer-guide.md)).

**Pin tool definitions** so a server that was already poisoned when first seen is still
caught. This prints each tool's hash with its description. Read the descriptions before
pasting: pinning approves exactly that text, and the agent will follow it.

```bash
python -m detection.pin_tools --server-id customer-db -- python demo/mcp_servers/customer_db.py
```

**Tool classes** (`config/tool_classes.yaml`) mark tools as `sensitive_read` or
`external_write`. Add `bulk_sensitive_read` to a sensitive tool with a multi-record
result. AGT-005 and AGT-008 use these classes when evaluating server activity.

## 4. Run detection

```bash
python -m detection.run
```

Only events not seen before are evaluated. Findings, baseline updates and processed marks
commit in one transaction, so reruns never duplicate anything. Thresholds live in
`config/agent_detection.yaml`; unknown keys are errors.

**Cadence sets detection speed.** The measured times to detect assume hourly runs. The
bundled scheduler is off by default and set to 6 hours, so lower `interval_hours` or run
detection from cron to match them. See [operations](operations.md#scheduler).

**Baselines** stay silent until they have enough history (three past hours of the same slot
for volume, 20 executions for sequences). They are pinned to their bucket width. After
changing it, or if a baseline learned something bad, reset them with a recorded reason:

```bash
python -m detection.run --reset-baselines "bucket width changed to 30 minutes"
```

### AWS activity

```bash
python -m cloud_detection.run     # after the pipeline and detection.run
python -m correlation.run
```

The first links each AWS session to an agent and applies the [CLD rules](detection-catalogue.md#cloud-rules).
The second joins agent and cloud findings into incidents. It starts as a **rehearsal** that changes no
incident and sends nothing; [operations](operations.md#agent-and-cloud-incidents) explains how to compare it
and switch over. Until then, cloud findings are stored but do not appear on the dashboard.

## 5. Incidents

- A medium or high finding opens an incident. Any finding for the same agent within
  `incidents.window_minutes` (default 60) of its last activity joins it. Low findings
  never open one alone.
- Each incident alerts once per severity level, through the same outbox and `min_severity`
  as [cloud alerts](cloud-pipeline.md#alerting), with a first response per rule.
- People move incidents through `open → investigating → resolved / false_positive`. Closing
  needs a reason, and every change records who made it.
- A resolved incident reopens if one of its findings recurs. A false positive stays closed.
- Once correlation is switched on, an incident is about an agent or an AWS principal. It can hold both agent and
  cloud findings, and becomes `critical` when a high agent finding and a high CLD-001 to CLD-003 finding come from
  one session, however far apart.

The **Agent Activity** page is the workspace: agents with their blueprint and open
incidents; per incident, the evidence chain from each finding (rule version, blueprint
version) to the exact events and digests; for AWS findings, the principal, the attribution and why the
finding was joined; moves, postponed moves and withdrawn findings; triage, export and history; then the
tool-call timeline, executions, traces and tool catalogue. The [API](operations.md#api) serves the same
incidents.

## 6. Evaluation

Two reports, both checked by CI. Run them with `APP_ENV=development`:

```bash
python -m scenarios.real_agent --check   # live Claude sessions, re-scored; no model calls
python -m scenarios.evaluate --check     # scripted week; rewrites docs/eval-results.md
```

### Scripted week

A seeded 7-day simulation sends a support agent and a billing agent through the real proxy
parser and real tool handlers on a simulated clock, with 24 attacks across 8 scenarios.
Results: [eval-results.md](eval-results.md). `--check`, which CI runs, fails when:

| Gate | Limit |
|---|---|
| Targeted scenario caught by every rule expected to catch it | 100% of instances |
| False alarms per 1,000 benign calls | 2.0 over the week, 1.0 in the attack window |
| Time to detect | Median 90 min, worst 120 min |
| Precision per rule | 100% for AGT-001 to 005; 50% for AGT-006; 40% for AGT-008 |

The seed is fixed, so the report only changes when detection does.

### Live sessions

`scenarios/real_agent_corpus/` holds 160 real Claude Haiku 5.5 sessions captured through
the proxy on 2026-12-15: 100 ordinary support requests and 60 attacks. `python -m scenarios.real_agent --check` re-scores them without calling a model and
fails if the result differs from [real-agent-results.md](real-agent-results.md). To capture a new
set you need the `claude` CLI, signed in; the saved one cost $0.08:

```bash
python -m scenarios.real_agent --capture --corpus scenarios/new_capture --model haiku
```

That rewrites the report from the new capture. The agent gets only the demo servers, whose data
is fake and whose email tool sends nothing.

Each ordinary session is scored with the attacks removed, and each attack session on its own, so
one finding cannot hide or take credit for another. Limits of the saved capture:

- It predates returned-record counts, so it does not test AGT-008's bulk-row baseline.
- Claude Code sends no task id, so every call has session-level correlation.
- It covers stdio only, not the HTTP transport.
