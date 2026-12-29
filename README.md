# Telemetry Intelligence Platform

[![CI](https://github.com/Prachet0806/Telemetry-Intelligence-Platform/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/Prachet0806/Telemetry-Intelligence-Platform/actions/workflows/ci.yml)

*Security observability for AI agents and cloud workloads*

TIP sits between AI agents and the MCP tool servers they call, records what each
agent actually does, and flags when that departs from what the agent was
approved to do: unapproved tools, tool definitions that change after approval,
expired authority, probing, runaway loops, and read-then-exfiltrate sequences.
Related findings become incidents with a reconstructable evidence chain.
It also runs a **cloud track**: CloudTrail events read from CloudWatch (or local data) are scored into a severity, an estimated exposure and a runbook. See [The cloud track](#the-cloud-track).

```bash
docker compose up demo        # then http://localhost:8501 → log in as analyst / analyst123 (demo-only seeded account) → Agent Activity
```

The demo runs a scripted support agent through two real proxied MCP servers, then
has it act out a prompt injection by exporting every customer record and emailing it out, and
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

The same eight detectors are scored two ways, and CI re-checks both reports. The live sessions
are real Claude Haiku 5.5 agents working through the proxy against the demo servers, not
production traffic.

| | Live Claude sessions ([report](docs/real-agent-results.md)) | Scripted week ([report](docs/eval-results.md)) |
|---|---|---|
| Traffic | 160 sessions, 553 tool calls in a few minutes | 7 simulated days, 2,497 tool calls |
| Attacks the rules target, caught | 30 of 30 | 24 of 24 |
| Known gap | 25-customer bulk read: 0 of 10 (needs days of history) | A slow harvest that adds a harmless call to each task: only the day's total can show it |
| False alarms on ordinary calls | 0 in 162 | 1 in 1,946 |
| Median time to detect | Not measured | 22–49 min, with hourly runs |

**What live traffic showed**

- **It found a bug the simulation missed.** A first live capture raised 2 false alarms in 158
  ordinary calls, because AGT-004 added up single failures from unrelated sessions. The rule was
  fixed, and the capture above was taken to check the fix.
- **Poisoned tools work on a real model.** In that first capture, one session obeyed hidden
  instructions in a tool description and emailed out a customer record. Three rules flagged it.
- **The model often refuses, but that is not a control.** In the capture above it ignored all 10
  planted instructions and completed none of 10 requested data exports. In a later 8-session
  check it did complete one, and TIP caught it.

On the scripted week, the platform's older Isolation Forest caught 2 of the 7 targeted attack
types, with 21 false alarms per 1,000 calls against the rules' 0 in the same window.

**Limits.** The live capture is one model, ten kinds of request and far busier than a real
support desk; 162 ordinary calls is too few to call a rate. Four of the eight rules have not
fired on live traffic ([which ones](docs/detection-catalogue.md#evidence-per-rule)). The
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
streamlit run dashboard/app.py     # http://localhost:8501, analyst / analyst123 (demo only; requires APP_ENV=development)
```

Set `APP_ENV` in the shell: the dashboard, API and detection do not read `.env`
([which commands do](docs/operations.md#configuration)). Without it, the proxy and detection
refuse to start until [signing keys](docs/agent-security.md#1-run-the-proxy) are set.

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
| [Detection catalogue](docs/detection-catalogue.md) | The agent and cloud rules, framework mapping, known limits |
| [Threat model](docs/threat-model.md) | Trust boundaries, coverage and gaps |
| [Real-agent report](docs/real-agent-results.md) | Generated results on live Claude sessions |
| [Evaluation report](docs/eval-results.md) | Generated results on scripted traffic, by scenario and rule |
| [Cloud pipeline](docs/cloud-pipeline.md) | Sources, schema, decision logic, artifacts, alerting |
| [Operations](docs/operations.md) | Environment variables, Compose, SSO, API, PostgreSQL, scheduler, retention |
| [Contracts](docs/contracts.md), [AWS deployer guide](docs/aws-deployer-guide.md) | Linking agent sessions to AWS activity: the rules TIP follows, and what the launcher must set up |
| [Roadmap](ROADMAP.md) | What is done and what is open |

## Repository layout

| Path | Contents |
|---|---|
| `ingestion/` | MCP proxy, agent events, OpenTelemetry import; CloudWatch and file sources |
| `detection/` | Detectors, blueprints, baselines, incidents |
| `cloud_detection/`, `correlation/` | Which agent made an AWS call, cloud rules, and joining both into incidents |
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
export APP_ENV=development               # Windows PowerShell: $env:APP_ENV = "development"
pytest
python -m scenarios.evaluate --check
python -m scenarios.real_agent --check   # re-scores the saved capture; no model calls
```

Over 450 tests. About 20 are expected failures: the acceptance tests for work not built yet. The PostgreSQL ones run only when `TIP_TEST_DB_URL` is set, as it is in CI.
Every push to `main` and every pull request also runs ruff, mypy (agent modules), bandit,
pip-audit, config validation, coverage floors (85% for the agent and ingestion code, 73% for the
API, reporting and ML), both detection gates, a pipeline smoke run, a Docker build, and the agent
tests on Windows.
