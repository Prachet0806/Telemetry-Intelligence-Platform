# Agent security

How to put TIP in front of an agent, what it records, and how findings become incidents. Rules:
[detection catalogue](detection-catalogue.md). Coverage and gaps: [threat model](threat-model.md).

## 1. Run the proxy

One proxy sits between one agent identity and one MCP server. It passes traffic through unchanged, and keeps
forwarding if recording fails.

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
| `--server-id` | Required. Stable server name, as used in blueprints and tool classes |
| `--agent-id` / `TIP_AGENT_ID` | Required. The agent's identity. The client's own name is kept only as `actor.client_name` |
| `--host-session` / `TIP_HOST_SESSION` | One ID per agent launch, shared by all its proxies and set by the launcher, never the model. Links a task that spans servers, and keeps reused execution ids apart. 2 to 64 letters, digits or `_+=,.@-`; the proxy won't start otherwise. Leave it unset on an HTTP proxy shared between launches |
| `--log` / `TIP_AGENT_EVENTS` | Where events go. Default `data/agent_events/`, one file per day. Several proxies can share it |
| `--max-message-bytes` / `TIP_MAX_MESSAGE_BYTES` | Default 16 MiB, up to 64 MiB. Larger messages are relayed but not parsed, and logged as `proxy.message.oversize`. Oversized HTTP requests get a 413 |
| `TIP_EVIDENCE_KEY`, `TIP_EVIDENCE_KEY_ID` | Required in production. Key the argument and result digests (HMAC-SHA256) |
| `TIP_LOG_KEY`, `TIP_LOG_KEY_ID` | Required in production. Key the log's hash chain. Give each agent [its own](#one-key-per-agent) |
| `TIP_TOOL_CLASSES_PATH` | Overrides the bundled tool classes. Use the same value for the proxy and detection |

The proxy, OTLP importer and detection read these from the process environment, not `.env`.

**HTTP proxies**

- Listens on IPv4 loopback only. For remote clients, put an authenticated gateway with TLS on the same host, and
  route each agent identity to its own proxy. Preserve MCP session and protocol headers.
- Requests with a browser Origin header are rejected. A gateway serving browsers must authenticate the caller and
  check the origin before removing it.
- Remote upstreams must use HTTPS in production. Request bodies need `Content-Length`; transfer-encoded ones get a 501.
- Each upstream MCP session is tracked separately, and clients reinitialize after expiry, deletion or a proxy
  restart. A server without sessions shares the proxy's own, so run one proxy per agent session there.
- Limits: 32 connections; 128 sessions with a one-hour idle timeout; 256 pending requests per session, for five
  minutes. Calls that time out or whose response wasn't seen are recorded as such.

### One key per agent

With one shared log key, any proxy host can write events in another agent's name. Give each agent its own key in
`config/log_keys.yaml`:

```yaml
schema_version: 1
keys:
  support-2026a: {agent_id: support-agent-01, status: active}
```

1. Set `TIP_LOG_KEY_ID` and `TIP_LOG_KEY` on that agent's proxies only. Events go to
   `data/agent_events/support-2026a/`. A proxy for another agent refuses the key.
2. On the detection host, add the secret to `TIP_PREVIOUS_LOG_KEYS`, a JSON map of key ID to secret.
3. Deploy the same `log_keys.yaml` to both. Secrets never go in it.

Only these keys can prove which agent a host session belongs to, which linking to AWS needs. Logs signed with a
shared key are still analysed. A file in which a key claims another agent is set aside as an integrity problem.

**Replacing a key:** add the new key as `active`, move the proxies to it, then on the detection host:

```bash
python -m ingestion.log_keys retire support-2026a "rotation"
```

This records where each file ends in `config/log_key_retirements/`. Commit that file, then set the key's status to
`retired`. Anything signed with it later is reported and not used. Keep its secret in `TIP_PREVIOUS_LOG_KEYS` until
its logs and sessions expire.

**After a compromise:** also set the record's `line_count` and `last_link` back to the last line you trust in each
file, and remove files you don't trust. The next run drops the sessions proven after that point. Findings already
made from those lines stay.

**Shared and evidence keys:** use independent secrets. Rotate a shared log key at a day boundary with the writers
stopped, or archive the current log and chain together and start a new file; a file refuses a second key. Keep the
old log key in `TIP_PREVIOUS_LOG_KEYS`, and an old evidence key's ID in the comma-separated
`TIP_PREVIOUS_EVIDENCE_KEY_IDS`, while their logs are kept.

### Damaged logs

Each daily file has a `.chain` file that links every line to the one before. Detection verifies it on every run. By
hand:

```bash
python -m ingestion.agent_events verify          # or: verify <path>
```

If a file fails, detection skips it, analyses the others, queues one high alert, records it in `agent_integrity_incidents`, and exits with failure on every run
until you deal with it. Restore the log and chain together from a trusted backup, or keep them elsewhere as evidence
and [record the loss](operations.md#retention).

If a proxy is killed while writing, its unfinished lines move to `<file>.torn-<time>` and the log carries on. That is
a warning, not an incident. Those lines are never analysed; delete the file once you have looked at it.

Keep unkeyed development logs apart from production logs.

## 2. What gets recorded

Prompts, tool arguments and tool results are never stored. Events use the `agent-1.0` schema
(`ingestion/agent_events.py`):

| Event | When | Key fields |
|---|---|---|
| `mcp.tools.listed` | `tools/list` response | One fingerprint per tool: SHA-256 of name, description, schemas and annotations |
| `agent.tool.invoked` | `tools/call` round trip | Tool, outcome (`success`, `tool_error`, `rpc_error`, `no_response`, `timeout`, `unobserved`), duration, argument and result digests, record counts for bulk tools |
| `agent.session.started` | Proxy start with a host session | Which agent the session belongs to. Ignored by every detector |
| `proxy.message.oversize` | Message over the limit | Direction, size, limit |
| Trace spans | Imported, see below | Operation category and allow-listed attributes |

**Executions.** A call's execution id is its `params._meta.executionId`, else its W3C trace id, else the proxy
session. Events record whether the client named a task (`execution`) or only the session is known (`session`); the
second lowers confidence.

**Traces.** If the agent sends W3C trace context (`params._meta.traceparent` or the HTTP `traceparent` header), import
its OpenTelemetry spans (OTLP/JSON, as the Collector's file exporter writes them) to see model, cloud and tool calls
on one timeline:

```bash
python -m ingestion.otel_import --file traces.jsonl --agent-id support-agent-01
```

Prompt and completion text is dropped. No detector reads spans.

## 3. Declare what the agent may do

**Blueprints** (`blueprints/<agent>.yaml`) list the approved tools. They are exported from the IAM governance system;
TIP only reads them. An agent without one has every call flagged. Invalid files stop the run.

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

**Pin tool definitions,** so a server that was already poisoned when first seen is still caught. This prints each
tool's hash and description. Read the descriptions first: pinning approves exactly that text, and the agent follows
it.

```bash
python -m detection.pin_tools --server-id customer-db -- python demo/mcp_servers/customer_db.py
```

**AWS roles** (schema version 2, provisional). Add the roles the agent may use to a version. `exclusive` and
`role_use` have no default, `approval` is required, and the agent needs [its own log key](#one-key-per-agent):

```yaml
    cloud_principals:
      - role_arn: arn:aws:iam::111122223333:role/agents/support-agent
        exclusive: true      # only this agent may use the role
        role_use: initial    # assumed by the launcher; chained: assumed from another role
```

This approves nothing in AWS; it tells TIP which use to expect. The launcher must also set the session name and
SourceIdentity ([deployer guide](aws-deployer-guide.md)).

**Tool classes** (`config/tool_classes.yaml`) mark tools as `sensitive_read` or `external_write` for AGT-005 and
AGT-008. Add `bulk_sensitive_read` to a sensitive tool that returns many records. Check the names against the server's
own `tools/list`. The proxy counts records in direct arrays, structured result arrays and the demo's JSON-encoded text
array.

## 4. Run detection

```bash
python -m detection.run
```

Only new events are evaluated. Findings, baselines and processed marks commit together, so reruns duplicate nothing.
Thresholds are in `config/agent_detection.yaml`; unknown keys are errors.

**Findings appear only when this runs.** The published detection times assume hourly runs, and the bundled
[scheduler](operations.md#scheduler) is off by default.

**Baselines** stay silent until they have enough history: three past hours of the same slot for volume, 20 executions
for sequences. After changing the bucket width, or if a baseline learned something bad, reset them with a reason:

```bash
python -m detection.run --reset-baselines "bucket width changed to 30 minutes"
```

### AWS activity

```bash
python -m cloud_detection.run     # after the pipeline and detection.run
python -m correlation.run
```

The first links each AWS session to an agent and applies the [CLD rules](detection-catalogue.md#cloud-rules). The
second joins agent and cloud findings into incidents. It starts as a **rehearsal** that changes no incident and sends
nothing; until you [switch over](operations.md#agent-and-cloud-incidents), cloud findings are stored but not shown on
the dashboard.

## 5. Incidents

- A medium or high finding opens an incident. Any finding for the same agent within `incidents.window_minutes`
  (default 60) of its last activity joins it. Low findings never open one.
- Each incident alerts once per severity level, through the same outbox and `min_severity` as
  [cloud alerts](cloud-pipeline.md#alerting).
- People move incidents through `open → investigating → resolved / false_positive`. Closing needs a reason, and every
  change records who made it.
- A resolved incident reopens if one of its findings recurs. A false positive stays closed.
- Once correlation owns incidents, an incident is about an agent or an AWS principal. It becomes `critical` when a high
  agent finding and a high CLD-001 to CLD-003 finding come from one session, however far apart.

The **Agent Activity** page shows agents with their blueprint and incidents; the evidence chain from each finding to
the exact events; for AWS findings, the principal, attribution and why they joined; triage, export and history; then
the timeline, executions, traces and tool catalogue. The [API](operations.md#api) serves the same incidents.
