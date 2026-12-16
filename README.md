# Telemetry Intelligence Platform

*Security observability for AI agents and cloud workloads*

TIP sits between AI agents and the MCP tool servers they call, records what each
agent actually does, and flags when that departs from what the agent was
approved to do: unapproved tools, tool definitions that change after approval,
expired authority, probing, runaway loops, and read-then-exfiltrate sequences.
Related findings become incidents with a reconstructable evidence chain.

```bash
docker compose up demo        # then http://localhost:8501 → log in as analyst / analyst123 → Agent Activity
```

The demo runs a support agent through two real proxied MCP servers, then
prompt-injects it into exporting every customer record and emailing it out, and
has a server quietly rewrite a tool's description. Both land in one incident.

```mermaid
flowchart LR
  A[AI agent] <--> P[MCP proxy<br/>observe only] <--> S[MCP servers]
  P --> L[(agent-1.0 events<br/>hashes, no payloads)]
  B[Blueprints from<br/>IAM governance] --> D
  L --> D[8 detectors<br/>rules + baselines] --> I[Incidents<br/>evidence chain, triage]
  I --> W[Agent Activity<br/>workspace]
  I --> N[Alerts once per<br/>severity level]
```

## Measured, not claimed

On a seeded 7-day simulation with 24 attack instances
([full report](docs/eval-results.md), regenerated and gated in CI):

| | Rules | Existing Isolation Forest |
|---|---|---|
| Targeted attack scenarios caught | 7 of 7, every instance | 2 of 7 (misses injection, stale authority, bulk harvest; blind to tool changes) |
| False alarms in the attack window | 0 per 1,000 benign calls | 21 per 1,000 |
| False alarms over the whole week | 0.5 per 1,000 benign calls | — |
| Median time to detect (hourly runs) | 22–49 min | — |

**With a real LLM agent.** The same detectors were scored on 160 live Claude Haiku 5.5
sessions captured through the proxy ([report](docs/real-agent-results.md)):

- All 30 attacks that happened and that the rules target were caught: 10 changed tool
  definitions, 10 records emailed outside, 10 runs of id probing.
- 10 bulk reads (25 customers each) were missed: that rule needs days of history first.
- The model refused or stopped short of the other 20: every prompt injection and every full
  export to an outside address.
- Ordinary sessions raised no false alarms in 162 calls. An earlier capture raised 2, which led
  to a fix in AGT-004; this second capture was taken to check it.
- In that earlier capture, one session obeyed a poisoned tool description and emailed out a
  customer record. Three rules flagged it.

**Limits.** The table above is scripted traffic. The live capture is one model, short, and far
busier than a real support desk. An eighth scripted scenario, twelve records read over an hour
through an approved tool, is
only partly caught (1 of 3): during business hours it looks like normal work. The
[write-up](docs/writeup.md) covers what the numbers do and don't show.

## Design rules

- **Identity comes from whoever deploys the proxy**, never from the agent.
- **Every event is judged by the blueprint version in force at its own time.**
- **Anomaly scores never authorize anything**, and neither does an LLM.
- **TIP observes; it does not block.** Enforcement belongs to the IAM and gateway layers.
- **No payloads.** Prompts, tool arguments and results are never stored, only digests.
- **Fail closed.** Anything other than an explicit `APP_ENV=development` is production.

## Quick start

Needs Python 3.11. Use a virtual environment: the pins are exact and will clash with other
projects sharing one interpreter.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

export APP_ENV=development         # Windows PowerShell: $env:APP_ENV = "development"
python demo/run_demo.py            # the demo story, without Docker
streamlit run dashboard/app.py     # http://localhost:8501, analyst / analyst123
```

Set `APP_ENV` in the shell: the dashboard, API and detection do not read `.env`
([which commands do](docs/operations.md#configuration)).

### Watch your own agent

```bash
# 1. Register this as the MCP server in your agent, instead of the server's own command
python -m ingestion.mcp_proxy --server-id customer-db --agent-id my-agent \
  -- python demo/mcp_servers/customer_db.py

# 2. After the agent has made some calls
python -m detection.run
```

Until `blueprints/` has a file for `my-agent`, every call is flagged as unapproved. HTTP
servers, blueprints, pinning and tool classes are in
[docs/agent-security.md](docs/agent-security.md).

## The cloud track

TIP began as a cloud-telemetry pipeline, and that half still runs: it reads CloudTrail
events from CloudWatch (or local data), and turns them into a severity, an estimated
exposure and a runbook, shown for Operations, Security, Executive and Engineering.

```bash
python scripts/run_pipeline.py --offline   # generated or local data; needs APP_ENV=development
```

Rules determine severity and ML provides supporting signals. The supervised model learns from CloudTrail labels generated by heuristic rules. Exposure figures are model estimates. [Cloud pipeline documentation](docs/cloud-pipeline.md).

## Documentation

| Read | For |
|---|---|
| [Write-up](docs/writeup.md) | The story: what was built, what measuring changed, what it doesn't show |
| [Agent security reference](docs/agent-security.md) | Proxy settings, events, blueprints, detection, incidents, evaluation gates |
| [Detection catalogue](docs/detection-catalogue.md) | The eight rules, framework mapping, known limits |
| [Threat model](docs/threat-model.md) | Trust boundaries, coverage and gaps |
| [Evaluation report](docs/eval-results.md) | Generated results on scripted traffic, by scenario and rule |
| [Real-agent report](docs/real-agent-results.md) | Generated results on live Claude sessions |
| [Cloud pipeline](docs/cloud-pipeline.md) | Sources, schema, decision logic, artifacts, alerting |
| [Operations](docs/operations.md) | Environment variables, Compose, SSO, API, PostgreSQL, scheduler, retention |
| [Roadmap](ROADMAP.md) | What is done and what is open |

## Repository layout

| Path | Contents |
|---|---|
| `ingestion/` | MCP proxy, agent events, OpenTelemetry import; CloudWatch and file sources |
| `detection/` | Detectors, blueprints, baselines, incidents |
| `blueprints/` | What each agent is approved to do |
| `scenarios/` | Attack simulation, real-agent capture, scoring and CI gates |
| `demo/` | Scripted support agent and MCP servers (no MCP SDK needed) |
| `processing/`, `ml/`, `decision/`, `explainability/` | Cloud track: features, rules, models, severity and exposure, narratives |
| `reporting/` | Database access, run history, alert outbox, briefs, exports |
| `dashboard/`, `api/` | Streamlit pages and the FastAPI service |
| `scripts/` | Pipeline, scheduler, retention, mock data |
| `config/` | Thresholds and policy, no secrets |

## Testing

```bash
pip install -r requirements-dev.txt
pytest
python -m scenarios.evaluate --check
python -m scenarios.real_agent --check   # re-scores the saved capture; no model calls
```

Over 330 tests. The PostgreSQL ones run only when `TIP_TEST_DB_URL` is set, as it is in CI.
Every push to `main` and every pull request also runs ruff, mypy (agent modules), bandit,
pip-audit, config validation, an 85% coverage floor on the agent and ingestion code, the
detection gates, a pipeline smoke run and a Docker build.
