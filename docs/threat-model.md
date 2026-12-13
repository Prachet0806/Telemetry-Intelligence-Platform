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
| Tool definitions (name, description, input schema) | Agents follow them; a changed description can carry instructions |
| The telemetry and findings themselves | The evidence for every incident |

## Trust boundaries

```
agent  ──JSON-RPC──▶  tip-mcp-proxy  ──JSON-RPC──▶  MCP server
                           │
                           ▼ append (locked, hashes only)
                     agent event log ──▶ detection ──▶ findings / incidents (SQLite)
                                            ▲                    │
                          blueprints (from IAM governance)       ▼
                                                     dashboard · API · webhook alerts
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
| Prompt injection → exfiltration | A record tells the agent to export all customers and email them | AGT-005 (sensitive read then external write), AGT-001 (unapproved tools), AGT-008 (unusual number of records read) | A few records an hour through *approved* tools during business hours (`slow_harvest`) is inside normal variation |
| Tool poisoning / "rug pull" | A server adds hidden instructions to a tool description after approval | AGT-002 (definition hash differs from the pinned hash, or from the first one seen) | Only for unpinned tools: a server poisoned *before* its first listing is trusted as is |
| Over-privilege, stale authority | Agent calls a tool outside its blueprint, or after its delegation expired | AGT-001, AGT-003, judged against the blueprint version in force at event time | — |
| Probing | Repeated calls to tools that do not exist or are denied | AGT-004 (failure burst) | Slow probing below the window threshold |
| Runaway loop / resource abuse | Agent hammers one tool for minutes | AGT-006 (volume vs own same-hour baseline) | Needs a few days of history; UTC hours, not each agent's local working day |
| Identity spoofing | Rogue client names itself after an approved agent | Proxy refuses to start without a configured agent ID | — |
| Bypassing the proxy | Agent reaches the MCP server directly | Not detectable by TIP | Servers must only be reachable through the proxy (deployment control) |
| Evidence loss or tampering | Concurrent writers overwrite lines; someone edits the log | Cross-process lock on appends; findings cite event IDs; run artifacts hashed | Log is not tamper-evident (no hash chain or signing); relies on file permissions |
| Sensitive data in telemetry | Payloads copied into logs | Only SHA-256 of arguments and results is stored | Hashes of low-entropy arguments (e.g. a customer ID) can be guessed by brute force |
| Reaching the dashboard or API | Unauthenticated read of incidents | API fails closed without a key; dashboard roles; `APP_ENV` defaults to production | One shared API key; dashboard passwords are not tied to an identity provider |
| Abusing the alert channel | Webhook pointed at an internal address, or plain HTTP | HTTPS only; private and metadata addresses refused; durable outbox | DNS can change between the check and the request (rebinding) |

## Non-goals

- TIP never decides authorization and never uses an anomaly score or an LLM to do so.
- TIP does not store prompts, tool arguments or tool results.
- TIP does not replace the IAM governance system as the source of agent identity and approval.
