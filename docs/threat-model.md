# Threat model: AI agents behind TIP

**Scope.** AI agents that call tools on MCP servers, with TIP's proxy in between.
TIP observes and detects; it does not block. Enforcement belongs to the IAM
governance layer (what an agent may do) and to the gateway or network (what it
can reach).

## What we protect

| Asset | Why it matters |
|---|---|
| Data reachable through tools (customer records, tickets) | The usual target of a misused agent |
| Agent authority: blueprints and delegations | Decides what counts as allowed |
| Tool definitions (name, description, schemas, annotations) | Agents follow them; a changed description can carry instructions |
| The telemetry and findings themselves | The evidence for every incident |

## Trust boundaries

```
agent  ──JSON-RPC──▶  tip-mcp-proxy  ──JSON-RPC──▶  MCP server
                           │
                           ▼ append (locked, hashes only)
                     agent event log ──▶ detection ──▶ findings / incidents (database)
                                            ▲                    │
                          blueprints (from IAM governance)       ▼
                                                     dashboard · webhook alerts
```

- **The agent is untrusted.** It may be prompt-injected or misconfigured. Nothing it
  says about itself is trusted: identity comes from the proxy's deployment
  (`--agent-id`); its self-reported name is kept only as `actor.client_name`.
- **MCP servers are semi-trusted.** Their first tool definitions are trusted on
  first use unless the blueprint pins their approved hashes; any difference from
  the pinned or first-seen hash is a finding.
- **Blueprints are trusted input**, exported read-only from IAM governance.

## Threats and coverage

| Threat | Example | What TIP does | Gap |
|---|---|---|---|
| Prompt injection → exfiltration | A record tells the agent to export all customers and email them | AGT-005 (sensitive read then external write), AGT-001 (unapproved tools), AGT-008 (unusual number of records read) | A few records an hour through *approved* tools, when each task also does something harmless, or the client names no tasks: only the day's total can show it |
| Tool poisoning / "rug pull" | A server adds hidden instructions to a tool description after approval | AGT-002 (definition hash differs from the pinned hash, or from the first one seen) | Only for unpinned tools: a server poisoned *before* its first listing is trusted as is |
| Over-privilege, stale authority | Agent calls a tool outside its blueprint, or after its delegation expired | AGT-001, AGT-003, judged against the blueprint version in force at event time | — |
| Probing | Repeated calls to tools that do not exist or are denied | AGT-004 (failure burst) | Probing slower than the window, or spread across many sessions |
| Runaway loop / resource abuse | Agent hammers one tool for minutes | AGT-006 (volume vs own same-hour baseline) | Needs a few days of history; UTC hours, not each agent's local working day |
| Slow detection run | Attack completes long before anyone is told | Detection is a batch job; measured times assume hourly runs | The bundled scheduler is off by default and set to 6 hours; nothing is found until a run |
| Identity spoofing | Rogue client names itself after an approved agent | Proxy refuses to start without a configured agent ID | — |
| Execution-id manipulation | Client reuses an id to merge tasks, or splits one task across ids | Executions keyed by agent + trusted host session + id; read→write across executions in one session still flagged | Without a host session, correlation is per proxy and marked as such |
| Resource exhaustion through the proxy | A server returns a huge message to exhaust memory | Messages over `--max-message-bytes` (16 MiB) are relayed in bounded chunks without parsing and logged as `proxy.message.oversize`; HTTP request bodies over the limit get 413 | An oversize reply to a pending call is later recorded as `no_response` |
| Bypassing the proxy | Agent reaches the MCP server directly | Not detectable by TIP | Servers must only be reachable through the proxy (deployment control) |
| Evidence loss or tampering | Concurrent writers overwrite lines; someone edits the log | Cross-process lock on appends; a hash chain beside every log file (keyed with `TIP_LOG_KEY`), verified during ingestion, with daily rechecks of unchanged closed shards and on demand with `python -m ingestion.agent_events verify`. A damaged file is set aside and alerted on while the others are still analysed. A file that detection has seen and that retention did not remove is reported as missing | A file deleted before detection ever read it leaves no trace. Links cut from the end before detection reads them look like a crash: the lines move to a `.torn-` file with a warning |
| Blinding detection with one bad file | An attacker damages one log to stop the run | Only that file is quarantined. One high alert per integrity problem, and the run exits non-zero | The alert needs a configured webhook; without one, only the exit code, console and dashboard show it |
| Forged identity between proxies | One proxy host writes events claiming to be another agent | [One log key per agent](agent-security.md#one-key-per-agent). A key that claims another agent has its file set aside and alerted on. Only such keys prove who owns a session, and the proof is kept and rechecked every run | It is opt-in: agents on a shared key are still open to this. A stolen key can write as its own agent until it is retired |
| Cloud evidence is altered or polluted | Someone edits stored CloudTrail events, or test data is mixed in | Its own signed log, indexed by account and event ID. Only events read from CloudWatch are accepted; raw access-key IDs are replaced by keyed digests | TIP trusts what CloudWatch returns; it does not check CloudTrail's own log-file signatures |
| Agent role misused in AWS | Someone else uses the agent's role, or the agent uses a role it wasn't given | CLD-004: no or unknown session identity on an exclusive role, wrong session name, unapproved role. CLD-002 and CLD-003: IAM changes and admin grants | Needs the role bound in a blueprint, and the launcher to set SourceIdentity. An unknown identity is reported after the 13-hour deadline |
| Dishonest launcher | It gives the proxy and AWS the same wrong session ID | — | Not detectable by TIP. The launcher is trusted ([deployer guide](aws-deployer-guide.md)) |
| Retention destroys evidence | A log is pruned while its incident is open | A daily file used by an active incident is kept whole, with its index rows. Each removal is recorded before it happens | A finding lists at most 200 event IDs. Files holding its later events are kept too, but have to be searched |
| Sensitive data in telemetry | Payloads copied into logs | Only digests of arguments and results are stored; with `TIP_EVIDENCE_KEY` they are keyed HMAC-SHA256, so low-entropy values cannot be guessed offline | Unkeyed digests are available in explicit development mode |
| Reaching the dashboard or API | Unauthenticated read of incidents or briefs | Both support OIDC: the API checks issuer, audience and scope per route, and the dashboard maps identity-provider groups to roles. Without an explicit `APP_ENV=development`, missing credentials mean no access | OIDC is optional. The fallback is one shared API key for every route but triage, and one password per dashboard role |
| Abusing the alert channel | Webhook pointed at an internal address, or plain HTTP | HTTPS only; every resolved address must be public; the connection is pinned to the validated IP with TLS still checking the host name; durable outbox | — |

## Seen on live traffic

From real Claude sessions through the proxy ([report](real-agent-results.md), [details](writeup.md#a-real-agent)):

| Threat | What the agent did | What TIP did |
|---|---|---|
| Tool poisoning | 1 of 20 sessions obeyed the poisoned description and emailed a record out | Flagged the changed definition in all 20, and the email |
| Prompt injection in a record | 0 of 20 sessions followed it | Nothing to flag. The injected chain is proven only on scripted traffic |
| Misuse by request: email one record outside | Did it in 20 of 20 | Flagged all 20 |
| Misuse by request: export everyone and email it | Exported in 3 of 20, emailed in none; a later 8-session check did both once | Flagged every export and the email |
| Probing ids | Did it in 20 of 20 | Flagged all 20 |
| Bulk read through an approved tool | Did it in 20 of 20 | Missed all 20: AGT-008 had no history yet |

Model refusals reduced the damage but varied between runs, so TIP does not count on them.

## Non-goals

- TIP never decides authorization and never uses an anomaly score or an LLM to do so.
- TIP does not store prompts, tool arguments or tool results.
- TIP does not replace the IAM governance system as the source of agent identity and approval.
