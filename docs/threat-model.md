# Threat model

**Scope.** AI agents that call tools on MCP servers through TIP's proxy, and what those agents do in AWS. TIP observes
and detects. It does not block, decide authorization, or replace the IAM governance system.

**What we protect:** data reachable through tools; agent authority (blueprints and delegations); tool definitions,
because agents follow the text in them; and the telemetry and findings, which are the evidence.

## Trust boundaries

```
agent  ──JSON-RPC──▶  tip-mcp-proxy  ──JSON-RPC──▶  MCP server
                           │
                           ▼ append (locked, hashes only)
                     agent event log ──▶ detection ──▶ findings / incidents (database)
                                            ▲                    │
                          blueprints (from IAM governance)       ▼
                                                     dashboard · API · webhook alerts
```

- **The agent is untrusted.** It may be prompt-injected or misconfigured, so nothing it says about itself counts.
- **MCP servers are semi-trusted.** Unpinned tool definitions are trusted on first use; any later change is a finding.
- **Blueprints are trusted**, exported read-only from IAM governance.
- **The launcher is trusted.** It sets the session ID for both the proxy and AWS. The agent must never hold a log key.

## Threats and coverage

| Threat | What TIP does | Gap |
|---|---|---|
| **Prompt injection → exfiltration:** a record tells the agent to export all customers and email them | AGT-005 (sensitive read then external write), AGT-001 (unapproved tools), AGT-008 (unusual number of records read) | A few records an hour through approved tools, when each task also does something harmless or the client names no tasks: only the day's total can show it |
| **Tool poisoning:** a server adds hidden instructions to a tool description after approval | AGT-002 | Unpinned tools only: a server poisoned before its first listing is trusted as is |
| **Over-privilege or stale authority** | AGT-001, AGT-003, by the blueprint version in force at event time | — |
| **Probing** tools that don't exist or are denied | AGT-004 | Slower than the window, or spread across many sessions |
| **Runaway loop** | AGT-006 | Needs a few days of history; UTC hours, not the agent's local day |
| **Slow detection:** the attack ends before anyone is told | Measured times assume hourly runs | Nothing is found until a run. The scheduler is off by default and set to 6 hours |
| **Identity spoofing:** a client names itself after an approved agent | The proxy won't start without a configured agent ID | — |
| **Execution-id manipulation:** merging tasks, or splitting one across ids | Executions are keyed by agent, trusted session and id. Read-then-write across executions of one session is still flagged | Without a host session, correlation is per proxy, and marked so |
| **Resource exhaustion** by a huge message | Messages over the limit are relayed in chunks without parsing; HTTP requests get a 413 | An oversize reply is later recorded as `no_response` |
| **Bypassing the proxy** | Not detectable | Servers must only be reachable through the proxy |
| **Evidence loss or tampering** | Locked appends and a keyed hash chain, verified at every run; unchanged closed files daily. A damaged file is set aside and alerted on. A missing file that retention did not remove is reported | A file deleted before detection read it leaves no trace. Links cut from the end before that look like a crash |
| **Blinding detection with one bad file** | Only that file is quarantined. One high alert per problem, and the run exits non-zero | Without a webhook, only the exit code, console and dashboard show it |
| **Forged identity between proxies** | [One log key per agent](agent-security.md#one-key-per-agent). A key claiming another agent has its file set aside. Session proofs are rechecked every run | Opt-in. A stolen key can write as its own agent until retired |
| **Altered or polluted cloud evidence** | A separate signed log that accepts only events read from CloudWatch. Raw access-key IDs become keyed digests | TIP does not check CloudTrail's own log-file signatures |
| **Agent role misused in AWS** | CLD-004: missing or unknown identity on an exclusive role, wrong session name, unapproved role. CLD-002 and CLD-003: IAM changes and admin grants | Needs the role in a blueprint, and the launcher to set SourceIdentity. An unknown identity is reported after 13 hours |
| **Dishonest launcher:** same wrong ID to the proxy and AWS | Not detectable | The launcher is trusted ([deployer guide](aws-deployer-guide.md)) |
| **Retention destroys evidence** | A daily file used by an active incident is kept whole. Each removal is recorded first | A finding lists at most 200 event IDs. Files with its later events are kept, but must be searched |
| **Sensitive data in telemetry** | Only digests are stored, keyed so that predictable values can't be guessed | Unkeyed digests in development mode |
| **Reaching the dashboard or API** | OIDC on both, with a scope per API route and roles on the dashboard. Missing credentials mean no access in production | OIDC is optional. The fallback is one shared API key (all but triage) and one password per role |
| **Abusing the alert channel** | HTTPS only, public addresses only, connection pinned to the checked address, durable outbox | — |

Results against a real model are in the [write-up](writeup.md#live-sessions).
