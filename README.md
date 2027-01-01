# Telemetry Intelligence Platform

[![CI](https://github.com/Prachet0806/Telemetry-Intelligence-Platform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Prachet0806/Telemetry-Intelligence-Platform/actions/workflows/ci.yml)

*Security observability for AI agents and cloud workloads*

TIP sits between AI agents and the MCP tool servers they call. It records what each agent does and flags
departures from what it was approved to do: unapproved tools, tool definitions changed after approval,
expired authority, probing, runaway loops, and reading sensitive data then sending it out. It can link an agent
to its activity in AWS, so one incident shows both. A separate [cloud track](#cloud-track) scores CloudTrail
activity as a whole.

```bash
docker compose up demo   # http://localhost:8501, log in as analyst / analyst123, open Agent Activity
```

The demo runs a scripted support agent through two real proxied MCP servers. It handles 25 normal cases, then
follows a prompt injection and emails out every customer record. Then a server rewrites a tool's description.
Both attacks land in one incident.

```mermaid
flowchart LR
  A[AI agent] <--> P[MCP proxy<br/>observe only] <--> S[MCP servers]
  P --> L[(agent-1.0 events<br/>hashes, no payloads)]
  B[Blueprints from<br/>IAM governance] --> D
  L --> D[8 detectors<br/>rules + baselines] --> I[Incidents<br/>evidence chain, triage]
  I --> W[Agent Activity<br/>workspace]
  I --> N[Alerts once per<br/>severity level]
```

## Measured results

CI re-checks both reports.

| | Live Claude Haiku 5.5 sessions ([report](docs/real-agent-results.md)) | Scripted week ([report](docs/eval-results.md)) |
|---|---|---|
| Traffic | 160 sessions, 553 tool calls in a few minutes, demo servers | 7 simulated days, 2,497 tool calls |
| Attacks the rules target, caught | 30 of 30 | 24 of 24 |
| Known gap | 25-customer bulk read: 0 of 10 (needs days of history) | A slow harvest that adds a harmless call to each task |
| False alarms on ordinary calls | 0 in 162 | 1 in 1,946 |
| Median time to detect | Not measured | 22–49 min, with hourly runs |

This is one model and a small sample, and four of the eight rules have
[not fired live](docs/detection-catalogue.md#evidence-per-rule). The [write-up](docs/writeup.md) covers the method,
what live traffic showed and the limits.

## Design rules

- **Identity comes from whoever deploys the proxy**, never from the agent.
- **Every event is judged by the blueprint version in force at its own time.**
- **Neither an anomaly score nor an LLM ever authorizes anything.**
- **TIP observes; it does not block.** Enforcement belongs to the IAM and gateway layers.
- **No payloads.** Prompts, tool arguments and results are never stored, only digests.
- **Fail closed.** Anything other than an explicit `APP_ENV=development` is production.

## Quick start

Needs Python 3.12. Use a virtual environment: the pins are exact.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt

export APP_ENV=development         # Windows PowerShell: $env:APP_ENV = "development"
python demo/run_demo.py            # the demo, without Docker
streamlit run dashboard/app.py     # http://localhost:8501, analyst / analyst123
```

Set `APP_ENV` in the shell: the dashboard, API and detection [do not read `.env`](docs/operations.md#configuration).
Without it, the proxy and detection need [signing keys](docs/agent-security.md#1-run-the-proxy) to start.

### Watch your own agent

```bash
# 1. Register this as the MCP server in your agent, instead of the server's own command
python -m ingestion.mcp_proxy --server-id customer-db --agent-id my-agent \
  -- python demo/mcp_servers/customer_db.py

# 2. After the agent has made some calls
python -m detection.run
```

Until `blueprints/` has a file for `my-agent`, every call is flagged as unapproved. See
[agent security](docs/agent-security.md) for HTTP servers, blueprints, pinning and tool classes.

## Cloud track

Reads CloudTrail events from CloudWatch (or local data) and turns them into a severity, an estimated exposure and
a runbook, for Operations, Security, Executive and Engineering. Rules set the severity; ML only supports it.
See [cloud pipeline](docs/cloud-pipeline.md).

```bash
python scripts/run_pipeline.py --offline   # generated or local data; needs APP_ENV=development
```

## Documentation

| Read | For |
|---|---|
| [Agent security](docs/agent-security.md) | Proxy, keys, blueprints, detection, incidents |
| [Detection catalogue](docs/detection-catalogue.md) | Agent and cloud rules, framework mapping, limits |
| [Operations](docs/operations.md) | Settings, Compose, SSO, API, PostgreSQL, upgrades, scheduler, retention |
| [Cloud pipeline](docs/cloud-pipeline.md) | Sources, schema, decision logic, outputs, alerting |
| [AWS deployer guide](docs/aws-deployer-guide.md) | What the launcher sets up to link an agent to AWS |
| [Contracts](docs/contracts.md), [AWS test results](docs/aws-test-results.md) | The exact rules for that link, and the evidence behind them |
| [Threat model](docs/threat-model.md) | Trust boundaries, coverage and gaps |
| [Write-up](docs/writeup.md) | How detection is measured, and what that changed |
| [Roadmap](ROADMAP.md) | What is done and what is open |

## Repository layout

| Path | Contents |
|---|---|
| `ingestion/` | MCP proxy, agent events, OpenTelemetry import; CloudWatch and file sources |
| `detection/` | Detectors, blueprints, baselines, incidents |
| `cloud_detection/`, `correlation/` | Which agent made an AWS call, cloud rules, joint incidents |
| `blueprints/` | What each agent is approved to do |
| `scenarios/` | Attack simulation, real-agent and multi-model capture, scoring and CI gates |
| `demo/` | Scripted support agent and MCP servers (no MCP SDK needed) |
| `processing/`, `ml/`, `decision/`, `explainability/` | Cloud track: features, models, severity, exposure, narratives |
| `reporting/` | Database, migrations, run history, alert outbox, exports |
| `dashboard/`, `api/` | Streamlit pages and the FastAPI service |
| `scripts/` | Pipeline, scheduler, retention, mock data |
| `config/` | Thresholds and policy, no secrets |

## Testing

```bash
pip install -r requirements-dev.txt
export APP_ENV=development               # Windows PowerShell: $env:APP_ENV = "development"
pytest
python -m scenarios.evaluate --check
python -m scenarios.real_agent --check   # re-scores the saved capture; no model calls
```

PostgreSQL tests run only when `TIP_TEST_DB_URL` is set, as in CI. CI also runs ruff, mypy, bandit, pip-audit,
config validation, coverage floors (85% for agent and ingestion code, 73% for the API, reporting and ML), a
pipeline smoke run, a Docker build, and the agent tests on Windows.
