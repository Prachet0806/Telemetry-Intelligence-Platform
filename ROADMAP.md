# Roadmap

## Done

| Milestone | Delivered |
|---|---|
| M0 Credibility fixes | Real provenance hashes, fail-closed `APP_ENV`, typed ingestion outcomes, versioned drift reference |
| M1 Proxy and events | Observe-only MCP proxy over stdio and Streamable HTTP, `agent-1.0` events, hash-chained logs |
| M2 Policy and detection | Versioned blueprints with pinned tool definitions, eight detectors, same-hour baselines |
| M3 Evaluation | Seeded simulation, Isolation Forest comparison, real-agent capture, CI gates |
| M4 Incidents and demo | Correlated incidents, evidence chain, triage, one-command demo, threat model, write-up |
| Stretch | OpenTelemetry traces, PostgreSQL, OIDC for API and dashboard, webhooks pinned against DNS rebinding |
| Agent-to-cloud incidents | [AWS assumptions confirmed](docs/aws-test-results.md); migrations and crash-safe logs; durable cloud evidence; one signing key per agent and a session registry; attribution and cloud rules; joint incidents with a rehearsal mode; API and dashboard. [Contracts](docs/contracts.md) |

The milestone plans are in git history.

## Open

In order of value:

1. **Wider live coverage.** More models; working-day pace over several days, so AGT-006 and AGT-008 can warm up; an
   agent that names its tasks, for AGT-007 and AGT-008's count of tasks that only read; an expired delegation
   (AGT-003); a planted instruction the model follows. The slow-harvest fix needs this check most. This would also
   give the first time to detect on live traffic. The tool is built ([how to run it](docs/writeup.md#other-models));
   the paid runs are not done.
2. **Live AWS check of the finished pipeline.** Catching up after downtime, and how often the cloud rules fire on
   normal traffic: the CLD-001 limit is a guess until then. An interrupted fetch loses nothing in tests against a
   stand-in, not yet against AWS.
3. **README demo GIF**: one incident, from an agent's attack to what it did in AWS.
4. **Baseline rollback.** Baselines can be reset, not restored to an earlier version.
5. **Finish the agent-to-cloud switch.** Load a real GenAI IAM Governance export in the new blueprint format, and
   compare the rehearsal with production on real data before `correlation` owns incidents.
6. **Agent incidents in the Executive view.** The four cloud reports say how risky the cloud activity is overall.
   They don't mention agent-to-cloud incidents.
7. **LegacyLock secret-access events** as another source.

Later: a rule for unusual role or session behaviour (CLD-005), and an import store for CSV and S3 data. The old CSV
and S3 adapters were removed because nothing used them, and imported records can't be production evidence.

## Boundaries

| Project | Owns |
|---|---|
| GenAI IAM Governance | What an agent is, who owns it, what it is approved to do |
| LegacyLock | Secrets and their release |
| **TIP** | What agents actually do, and detecting deviations |

TIP reads approvals from files (`blueprints/*.yaml`), not a live API.

**Out of scope:** blocking calls; an LLM or anomaly score deciding authorization; storing prompts, secrets or
payloads; multi-tenant RBAC; comparing agents with each other; a frontend rewrite.
