# Telemetry Intelligence Platform

*Security observability for AI agents and cloud workloads*

TIP sits between AI agents and the MCP tool servers they call, records what each
agent actually does, and flags when that departs from what the agent was
approved to do: unapproved tools, tool definitions that change after approval,
expired authority, probing, runaway loops, and read-then-exfiltrate sequences.
Related findings become incidents with a reconstructable evidence chain.

```bash
docker compose up demo        # then http://localhost:8501 → Agent Activity (analyst / analyst123)
```

The demo runs a support agent through two real proxied MCP servers, then
prompt-injects it into exporting every customer record and emailing it out, and
has a server quietly rewrite a tool's description. Both land in one incident.

```mermaid
flowchart LR
  A[AI agent] <--> P[tip-mcp-proxy<br/>observe only] <--> S[MCP servers]
  P --> L[(agent-1.0 events<br/>hashes, no payloads)]
  B[Blueprints from<br/>IAM governance] --> D
  L --> D[8 detectors<br/>rules + baselines] --> I[Incidents<br/>evidence chain, triage]
  I --> W[Agent Security workspace]
  I --> N[Alerts once per<br/>severity level]
```

**Measured, not claimed.** On a seeded 7-day simulation with 24 attack instances
([full report](docs/eval-results.md), regenerated and gated in CI):

| | Rules | Existing Isolation Forest |
|---|---|---|
| Targeted attack scenarios caught | 7 of 7, every instance | 2 of 7 (misses injection, stale authority, bulk harvest; blind to tool changes) |
| False alarms in the attack window | 0 per 1,000 benign calls | 21 per 1,000 |
| Median time to detect (hourly runs) | 22–49 min | — |

One scenario stays a partial gap: twelve records read over an hour through an
approved tool. The rules catch it at a quiet hour (1 of 3); during business hours
it is inside normal variation. Traffic is scripted, not a live
LLM; see [the write-up](docs/writeup.md) for what that does and doesn't show.

**Design rules.** Identity comes from whoever deploys the proxy, never from the
agent. Every event is judged against the blueprint version in force at its own
time. Anomaly scores never authorize anything. TIP observes; enforcement belongs
to the IAM and gateway layers. Threats and gaps: [docs/threat-model.md](docs/threat-model.md).
Rules and framework mapping: [docs/detection-catalogue.md](docs/detection-catalogue.md).

---

## Cloud telemetry decision briefs

The original platform turns cloud telemetry into **one decision, told four ways**:
a severity tier, estimated USD exposure, and a runbook presented for Operations,
Security, Executive, and Engineering. Rules and configuration make the decision,
ML supports it, and nothing is auto-enforced.

```mermaid
flowchart LR
  S[CloudWatch or local source] --> V[Validate and ingest]
  V --> R[Rules and YAML policy]
  V --> M[Supporting ML]
  R --> D[Severity, exposure, runbook]
  M -. advisory .-> D
  D --> O[Operations]
  D --> Q[Security]
  D --> E[Executive]
  D --> G[Engineering]
```

- **Numbers stay consistent.** Exposure is capped by severity so a Low-severity result cannot headline a high-severity loss estimate.
- **ML claims are qualified.** Label provenance is tracked; agreement with supplied labels is not called detection accuracy.
- **Production fails closed.** Development can fall back CloudWatch → local JSON → mock; production refuses substitute input.
- **Policy lives in YAML.** Thresholds, multipliers, and playbooks can change without code edits.

**Not claimed:** Calibrated losses; exposure multipliers are heuristics.

## Overview

The **Telemetry Intelligence Platform** is an end-to-end pipeline that ingests cloud telemetry (real AWS CloudWatch or local mock data), applies deterministic rules and ML, and produces **severity assessments, financial impact estimates, and operational playbook recommendations** for multiple stakeholder audiences.

The system is designed around:

* **Separation of concerns** — ingestion, processing, ML, decision, and reporting are fully independent layers
* **Responsible ML** — ML is decision-support only; no automated enforcement
* **Controlled fallback** — development can fall back from CloudWatch to local JSON and then generated mock data; production fails closed when enabled CloudWatch is unavailable or required local input is missing. GenAI summaries fall back to deterministic text.
* **Multi-stakeholder design** — the same pipeline serves Operations, Security, Executive, and Engineering audiences via purpose-built views

---

## Architecture

```
Data Source (CloudWatch or Local)
 ↓
 Source Router (CloudWatch → local JSON → development mock)
 ↓
 Schema Validation & Ingestion
 ↓
 Feature Engineering
 ↓
 Baseline Rules (Deterministic) ML Detection
 (admin IAM, resource spike, etc.) (Supervised + Unsupervised)
 ↓ ↓
 └──────────────┬─────────────────────┘
 ↓
 Decision Intelligence Layer
 ├─ Severity Engine (Low / Moderate / High / Critical)
 ├─ Impact Estimator (USD exposure estimate)
 ├─ Action Recommender (YAML-driven playbooks)
 └─ Client Brief Builder (structured decision brief)
 ↓
 Stakeholder-Specific Outputs
 ├─ Operations — Runbook checklist + urgency
 ├─ Security — Threat signals + model metrics
 ├─ Executive — Risk posture + exposure + GenAI narrative
 └─ ⚙ Technical — Full pipeline + ML diagnostics
```

---

## Project Structure

```
ai-telemetry-intelligence/
│
├── config/ ← Runtime configuration (no secrets)
│ ├── severity_thresholds.yaml ← Signal → severity mapping
│ ├── impact_model.yaml ← Financial exposure multipliers + severity caps
│ ├── playbooks.yaml ← Severity → action lists
│ ├── cloudwatch.yaml ← AWS log group, lookback, region
│ ├── detection.yaml ← Isolation Forest contamination / seed
│ ├── alerts.yaml ← Severity alerting (webhook + threshold)
│ ├── severity_weights.yaml ← Weighted severity score (#10)
│ ├── drift.yaml ← PSI/KS/label-delta thresholds (#8)
│ ├── scheduler.yaml ← Run interval for pipeline + agent detection (#2)
│ ├── roles.yaml ← Dashboard users + page ACLs (#18)
│ └── retention.yaml ← History/artifact TTLs (prune.py)
│
├── api/
│ └── main.py ← FastAPI: /health, /brief/latest, /brief/{id}, /runs, /export/csv|pdf (#16)
│
├── data/
│ ├── raw/ ← Telemetry input (JSON)
│ └── processed/ ← Features, models, metrics, rejects
│
├── ingestion/
│ ├── load_logs.py ← Core JSON loader + schema validation
│ ├── validate_schema.py ← Field-level schema enforcement
│ ├── agent_events.py ← agent-1.0 event schema + append-only JSONL store (M1)
│ ├── mcp_proxy.py ← Observe-only stdio MCP proxy (M1)
│ ├── cloudwatch_connector.py ← boto3 CloudWatch fetcher (paginated, watermark-aware)
│ ├── cloudwatch_normalizer.py ← CloudTrail → internal schema mapping
│ ├── base.py ← SourceAdapter protocol (#3)
│ ├── csv_adapter.py ← Local CSV/Parquet source (#3)
│ ├── s3_adapter.py ← S3 CSV source (#3)
│ └── source_router.py ← CloudWatch/local JSON/mock routing + watermark read
│
├── processing/
│ ├── feature_engineering.py ← Behavioral + temporal features
│ └── baseline_rules.py ← Deterministic risk heuristics
│
├── ml/
│ ├── supervised.py ← Logistic Regression risk classifier
│ ├── unsupervised.py ← Isolation Forest anomaly detection
│ ├── evaluation.py ← Baseline vs ML + PR-AUC + threshold selection (#7)
│ ├── drift.py ← PSI/KS/label-drift vs reference_stats.json (#8)
│ └── model_selection.py ← LR/RF/XGBoost PR-AUC CV, reporting-only (#24)
│
├── blueprints/ ← Per-agent approved tools, owner, delegation expiry (versioned, M2)
├── detection/ ← Agent detectors AGT-001..007, baselines, runner (M2), incidents (M4)
├── scenarios/ ← Seeded attack simulation + evaluation report and CI gate (M3)
├── decision/ ← Decision Intelligence Layer
│ ├── decision_context.py ← DecisionContext dataclass (signal snapshot)
│ ├── severity_engine.py ← Cascade + weighted score_severity (#10)
│ ├── impact_estimator.py ← Heuristic exposure + estimate_impact_detailed (#12)
│ ├── action_recommender.py ← Playbook lookup by severity
│ ├── playbook_registry.py ← Loads + enriched triage actions (#13)
│ ├── triage_store.py ← SQLite triage status (init_run/set_status/get_run)
│ └── config_validation.py ← Fail-fast YAML config checks (all configs)
│
├── reporting/
│ ├── client_brief_builder.py ← Consulting-grade structured brief
│ ├── stakeholder_views.py ← Four audience-specific adapters
│ ├── narrative_generator.py ← GenAI or deterministic narrative + source/latency/consistency metadata
│ ├── narrative_log.py ← Briefing quality log (source, fallback reason, latency, consistency)
│ ├── recommendation_metrics.py ← Action follow-through: done/skip rates, time to done, skip reasons
│ ├── notifications.py ← Severity webhook alerts
│ ├── history_store.py ← SQLite run history + watermark (#11, WAL-safe)
│ ├── export_utils.py ← CSV/PDF brief export (#16)
│ └── json_logging.py ← Structured JSON logging (--json-logs)
│
├── explainability/
│ ├── genai_explainer.py ← Gemini API wrapper (optional)
│ ├── attribution.py ← Lightweight feature attribution (#23)
│ └── prompt_templates.py ← EXPLANATION_PROMPT + DECISION_NARRATIVE_PROMPT
│
├── dashboard/
│ ├── app.py ← Home page (hero + source badge + nav + dev-defaults warning)
│ ├── auth.py ← RBAC gate: check_login/dev_defaults_in_use/warn_if_dev_defaults (#18)
│ ├── components/
│ │ ├── severity_card.py ← Colour-coded risk badge
│ │ ├── impact_card.py ← USD exposure metric
│ │ ├── action_panel.py ← Interactive runbook checklist
│ │ └── metrics_table.py ← Ingestion / ML / threshold-selection tables
│ └── pages/
│ ├── 1_Operations.py ← SRE view (runbook + triage status controls)
│ ├── 2_Security.py ← SOC view
│ ├── 3_Executive.py ← C-Suite view (exposure + sensitivity range chart)
│ ├── 4_Technical.py ← Engineering view (PR-AUC + drift)
│ ├── 5_History.py ← Trends, recommendation follow-through, briefing quality, CSV exports (#17)
│ └── 6_Agent_Activity.py ← Agent tool-call timeline, execution chains, tool catalogue (M1)
│
├── scripts/
│ ├── run_pipeline.py ← End-to-end pipeline (runnable module; --offline/--dry-run/--skip-alerts/--json-logs/--retrain)
│ ├── scheduler.py ← Interval loop: pipeline, then agent detection (#2)
│ ├── prune.py ← Retention TTL pruning (config/retention.yaml)
│ └── generate_mock_telemetry.py ← Synthetic data with --scenario attack/drift
│
├── tests/ ← Pytest suite (schema, ML, decision layer, routing)
├── .github/workflows/ci.yml ← Lint-free compile + config gate + tests
├── pytest.ini
├── .env.example ← Credential template (safe to commit)
├── requirements.txt / requirements-dev.txt
└── README.md
```

---

## Telemetry Schema

All events (from CloudWatch or mock generator) conform to this internal schema:

```json
{
 "event_id": "string (UUID)",
 "timestamp": "ISO-8601 UTC",
 "event_type": "auth | iam_change | api_call",
 "actor_type": "human | service",
 "actor_id": "string",
 "source_ip": "string",
 "region": "string",
 "resource_type":"string",
 "action": "string (CloudTrail eventName or mock action)",
 "risk_level": "low | medium | high",
 "metadata": {
 "policy_scope": "read | write | admin",
 "resource_count": "integer",
 "login_success": "boolean"
 }
}
```

CloudTrail events are normalized to this schema automatically via `cloudwatch_normalizer.py`.

---

## Agent Telemetry (MCP proxy)

`ingestion/mcp_proxy.py` sits between an AI agent and one MCP server, over stdio
or Streamable HTTP.
It relays every byte unchanged and never blocks; alongside, it appends
`agent-1.0` events to daily files in `data/agent_events/` (override with `--log` or
`TIP_AGENT_EVENTS`):

| Event | When | Key fields |
|---|---|---|
| `mcp.tools.listed` | `tools/list` response | SHA-256 per tool of name + description + input schema |
| `agent.tool.invoked` | `tools/call` round trip | tool, outcome (`success` / `tool_error` / `rpc_error` / `no_response`), duration, argument and result hashes |

Every event carries `actor.id` (the agent), `execution.session_id` (one proxy
process) and `execution.execution_id` (the call's `params._meta.executionId`,
else the session). Payloads are never stored, only their hashes.

`--agent-id` (or `TIP_AGENT_ID`) is required: identity comes from whoever deploys
the proxy, never from the client, so a rogue agent cannot claim an approved
agent's blueprint. The name the client reports is kept as `actor.client_name`.
Several proxies can share one log; appends are locked across processes.

| Proxy setting | Why |
|---|---|
| `--host-session` / `TIP_HOST_SESSION` | Set by whatever launches the agent's proxies (never the model): one id shared by all of an agent session's proxies, so a task spanning servers correlates, and an execution id reused in another session never merges with this one |
| `--max-message-bytes` / `TIP_MAX_MESSAGE_BYTES` | Default 16 MiB. Larger messages are relayed unchanged in bounded chunks but not parsed; logged as `proxy.message.oversize` |
| `TIP_EVIDENCE_KEY`, `TIP_EVIDENCE_KEY_ID` | Argument and result digests become HMAC-SHA256 under this key, so predictable values cannot be guessed from their hash; rotate by changing both |
| `TIP_LOG_KEY` | Keys the hash chain written beside every log file. `python -m ingestion.agent_events verify` checks it; detection checks it on every run |

**Traces.** If the agent sends W3C trace context (a call's `params._meta.traceparent`,
or the HTTP `traceparent` header), each tool call records its trace id. Import the
agent's OpenTelemetry spans (OTLP/JSON, as the Collector's file exporter writes them)
with `python -m ingestion.otel_import --file traces.jsonl`, and the workspace shows
an execution's model calls, cloud API calls and tool calls on one timeline. Only
allow-listed span attributes are kept (model, token counts, cloud service and
operation), never prompt or completion text; spans are context only and no
detector reads them.

```bash
# Normal traffic from a scripted support agent through two proxied demo servers
python demo/support_agent.py --executions 25

# Wrap any stdio MCP server (e.g. register this command as an MCP server in Claude Code)
python -m ingestion.mcp_proxy --server-id customer-db --agent-id claude-code \
  -- python demo/mcp_servers/customer_db.py

# Or front an HTTP MCP server: point the agent at http://127.0.0.1:8765 instead
python -m ingestion.mcp_proxy --server-id crm --agent-id claude-code \
  --http-upstream https://crm.example/mcp --listen 127.0.0.1:8765
```

### Agent detection

```bash
python -m detection.run        # evaluates only events not seen before
```

Eight detectors (catalogue and threat mapping: `docs/detection-catalogue.md`):
five deterministic rules (unapproved tool, tool-definition drift against pinned
or first-seen hashes, expired or revoked delegation, failed-call bursts,
sensitive read followed by an external write) and three behavioral ones (call
volume, distinct sensitive records read, and never-seen tool sequences). The
volume baselines compare each hour with the same hour on the same kind of day,
persist per agent in the history database, and stay silent until warmed up.
Pin approved tool definitions in a blueprint with
`python -m detection.pin_tools --server-id <id> -- <server command>`. Each event is judged against the blueprint
version in force at its own time. Findings, baseline updates and processed
events commit in one transaction, so reruns never duplicate anything.

### Detection evaluation

```bash
python -m scenarios.evaluate --check   # ~30 s; writes docs/eval-results.md
```

A seeded 7-day simulation runs a support agent and a billing agent through the
real proxy parser and real demo tool handlers on a simulated clock, with 24
attack instances across 8 scenarios (tool poisoning, schema swap after
approval, prompt-injected export and exfiltration, denied-call retry loop,
runaway call loop, expired delegation, bulk harvest through approved tools, and
a slow harvest kept as a partial gap). Detection runs hourly. On the committed
seed, every targeted scenario is caught by its expected rules (median 22–49
minutes at an hourly cadence), with 0.5 false alarms per 1,000 benign calls over
the week and none in the attack window, against 21 per 1,000 for the existing
Isolation Forest on the same window. Full results: [docs/eval-results.md](docs/eval-results.md).
CI fails if any targeted scenario stops being caught or false alarms rise
above 2 per 1,000.

### Incidents

After each detection run, findings are grouped into incidents: a medium or high
finding opens one, and any finding for the same agent within
`incidents.window_minutes` (default 60) of its last activity joins it. Low
findings (novel sequences) never open an incident alone. Each incident alerts
once per severity level through the durable outbox (`min_severity` from
`config/alerts.yaml`), with a first response per rule. People move incidents
through `open → investigating → resolved / false_positive`; closing needs a
reason, and every change is recorded with who made it.

The **Agent Activity** page is the workspace: an overview of all agents with
their blueprint and open incidents; per incident, the evidence chain from each
finding (rule version, blueprint version in force) to the exact events and their
argument and result hashes; status history and triage; then the tool-call
timeline, execution chains and tool catalogue. Demo servers live in
`demo/mcp_servers/` and need no MCP SDK; `python demo/run_demo.py` runs the whole
story locally.

---

## Data Sources & Fallback Chain

In development, the router tries the following sources in order:

```
1. AWS CloudWatch Logs (if credentials + log group reachable)
 ↓ fail
2. Local JSON file (data/raw/telemetry_logs.json — cached real or mock data)
 ↓ missing
3. Auto-generated mock (`generate_mock_telemetry.py`, development only)
```

If development has no usable local JSON file, the router generates mock data and
reports `data_source: "mock"`. A later run reads the saved file as `local`.
This automatic generation is disabled in production. If CloudWatch is enabled
and unavailable in production, the router fails closed rather than using local
or mock data. If CloudWatch is disabled, production may use an existing local
JSON file but will not generate one. `--dry-run` never generates mock input; if
it needs fallback data, provide an existing local JSON file. With production
CloudWatch enabled, an unavailable CloudWatch source still fails closed.
`--offline` forces the local-input path, so CI explicitly creates its smoke
fixture before running it.

Valid events are deduplicated by `event_id` (first occurrence wins); the number
of dropped duplicates is reported as `duplicate_events` in the ingestion stats.
The standalone `CSVAdapter` and `S3Adapter` can read CSV/Parquet and S3-hosted
CSV when called directly; the automatic router does not select these adapters.
Ingestion fails loudly rather than silently: invalid or inverted time windows and
malformed watermarks raise, adapters refuse over-limit batches instead of
truncating, and CloudWatch reports a typed `cloudwatch_outcome`
(`success` / `empty` / `unavailable` / `failed` / `disabled`, plus
`cloudwatch_error` on failure) in the ingestion stats.

The dashboard displays a source badge on every page:
- **Live Data** — AWS CloudWatch
- **Local Data** — Cached / fallback
- ⚪ **Mock Data** — Auto-generated

---

## Decision Intelligence Layer

After ML detection, a dedicated layer translates signals into business decisions.

### Severity Engine (`decision/severity_engine.py`)

Reads thresholds from `config/severity_thresholds.yaml`:

| Level | When triggered (>= threshold) |
|---|---|
| **Critical** | High-risk % >= 20% or anomaly rate >= 15% |
| **High** | High-risk % >= 10% |
| **Moderate** | Anomaly rate >= 8% or admin-scope rate >= 20% |
| **Low** | All signals below thresholds |

### Impact Estimator (`decision/impact_estimator.py`)

Applies heuristic multipliers from `config/impact_model.yaml` to a base operational incident cost to produce an estimated financial exposure in USD. Multipliers fire on high-risk event %, anomaly rate, event volume (blast radius), and admin-scope activity rate. These multipliers are organisational heuristics, not calibrated losses.

`estimate_impact_detailed` additionally returns a ±`sensitivity_pct` (default 25%) low/high range plus pro-rated breakdowns by event category/region — surfaced as `Estimated Financial Exposure Range` + `Impact Breakdown` in the brief and as a sensitivity chart on the Executive page.

Because multipliers can be driven by background dataset characteristics, the result is **always clamped to a per-severity cap** (`impact_caps` in the same YAML, defaulting to the Low cap when no severity is passed) so the reported exposure can never contradict the assessed severity tier — e.g. a Low-severity run will not headline a $600K exposure.

### Action Recommender (`decision/action_recommender.py`)

Looks up severity in `config/playbooks.yaml` and returns the relevant operational runbook. **No code change required to update action lists** — just edit the YAML.

### Client Brief (`reporting/client_brief_builder.py`)

Produces a structured brief consumed by all stakeholder views and GenAI narratives:

```json
{
 "Executive Summary": "Operational telemetry indicates HIGH risk posture...",
 "Severity": "High",
 "Estimated Financial Exposure": "$600,000.00",
 "Recommended Actions": ["...", "..."],
 "Confidence Level": "Provisional (strong agreement with supplied labels; labels are not independently reviewed)",
 "Signal Summary": { ... }
}
```

The brief also carries a `Generated At` ISO timestamp so consumers can verify freshness.

---

## Alerting

When the decision severity meets or exceeds a configurable tier, the pipeline
queues an alert in its SQLite outbox and attempts delivery to a configured
webhook (Slack, MS Teams, PagerDuty, ...).

Configuration lives in `config/alerts.yaml`:

| Key | Default | Purpose |
|---|---|---|
| `enabled` | `true` | Master switch |
| `min_severity` | `High` | Alert when severity >= this tier |
| `webhook_url` | `""` | Incoming webhook URL, `https://` only (env override: `ALERT_WEBHOOK_URL`) |

Alerting is best-effort: delivery failures are retried from the outbox and do
not block the pipeline. The run metrics are written before delivery, so
`run_metadata.alert_sent` is currently `null`; `alert_status` records the
pre-dispatch state. The SQLite alert outbox is the delivery record.

---

## Dashboard

Launch with:
```bash
streamlit run dashboard/app.py
```

| Page | Audience | Key Components |
|---|---|---|
| **Home** | All | Decision brief hero, source badge, RBAC login, navigation |
| ** Operations** | SRE / Platform Eng | Severity card, action checklist, triage status controls, urgency window |
| ** Security** | SOC / Security Eng | Detection charts, model report, feature explorer |
| ** Executive** | C-Suite / Board | Risk level, exposure + sensitivity range chart, GenAI consulting narrative labelled with its source and an automatic consistency check |
| **⚙ Technical** | Engineering / ML | Full metrics, PR-AUC, drift, raw JSON |
| **Agent Activity** | Security / Engineering | Agent overview, incidents with evidence chain and triage, tool-call timeline, execution chains, tool catalogue |
| **History** | All (RBAC-gated) | Exposure/anomaly time-series, run table, recommendation follow-through, executive-briefing quality, CSV exports, per-run brief inspector |

RBAC lives in `dashboard/auth.py` + `config/roles.yaml` and is enforced before
the Home and stakeholder pages load telemetry. The environment example selects
`development` for local use; set all four `DASH_PASS_*` values before exposing
the dashboard. Fallback passwords work only with an explicit
`APP_ENV=development`; an unset or unknown `APP_ENV` is treated as production.
`data/history.db` is local-only (gitignored).

---


### Measuring whether the outputs are used and trustworthy

- **Recommendation follow-through** (History page): for every playbook action, how often it was recommended, done or skipped, the median hours from the recommending run to "done", and the latest skip reasons. It is computed from the existing triage tables, so status changes on the Operations page feed it directly. An action that keeps getting skipped is a candidate to reword, re-route or drop.
- **Executive briefing quality** (History page): every briefing is logged with its source (Gemini or template), the fallback reason if any, latency, and whether the text states the same severity and dollar exposure as the brief. The page shows the share written by Gemini, the consistency pass rate, p50/p95 latency and fallback reasons. Briefing text itself is not stored. The Executive page labels each briefing with its source and warns when the check fails. A briefing is generated once per run per session, so page reruns don't call the model again.
- **Exports**: run history and follow-through download as CSV for Excel or Google Sheets.

## Quick Start

### 1. Install dependencies

Use a virtual environment: the pins are exact and will clash with other projects
sharing one interpreter.

```bash
python -m venv .venv
source .venv/bin/activate          # Windows PowerShell: .venv\Scripts\Activate.ps1
pip install -r requirements.txt    # requirements-dev.txt adds tests, linters and scanners
```

### 2. Configure environment

```bash
cp .env.example .env
# Fill in GOOGLE_API_KEY and/or AWS credentials (all optional)
```

| Variable | Required | Purpose |
|---|---|---|
| `GOOGLE_API_KEY` | Optional | Enables GenAI consulting narratives |
| `APP_ENV` | Required for local runs | One rule everywhere (`common/env.py`): only an explicit `development` enables the open API, default dashboard passwords and local/mock data fallback. Unset or any other value is production, which fails closed, including the pipeline when CloudWatch is unavailable |
| `AWS_ACCESS_KEY_ID` | Optional | Activates live CloudWatch ingestion |
| `AWS_SECRET_ACCESS_KEY` | Optional | Activates live CloudWatch ingestion |
| `AWS_SESSION_TOKEN` | Optional | For temporary STS credentials |
| `AWS_DEFAULT_REGION` | Optional | Default: `us-east-1` |
| `CLOUDWATCH_LOG_GROUP` | Optional | Default: `CloudTrail/DefaultLogGroup` |
| `ALERT_WEBHOOK_URL` | Optional | Webhook for severity alerts (overrides `config/alerts.yaml`) |
| `DASH_PASS_OPERATOR` / `DASH_PASS_ANALYST` / `DASH_PASS_EXECUTIVE` / `DASH_PASS_ADMIN` | Required in production | Dashboard RBAC passwords; local development may use documented fallback passwords |
| `API_KEY` | Required in production without OIDC | Legacy shared bearer key for API data and export routes; ignored once `OIDC_ISSUER` is set; `/health` remains public |
| `AI_TELEMETRY_DB_URL` | Optional | `postgresql://...` to share one PostgreSQL database across instances instead of the local SQLite file; when set, every run uses it (including `--output-dir` runs) |
| `OIDC_ISSUER`, `OIDC_AUDIENCE` | Recommended | API accepts only JWTs from this issuer for this audience (keys from its JWKS, asymmetric algorithms only); scope `tip:read` for briefs and runs, `tip:export` for exports |

### 3. Run the pipeline

```bash
python scripts/run_pipeline.py
```

Only one run per database at a time: a second run started while one is in
progress (for example the dashboard button during a scheduled run) prints
`[BUSY]` and exits with code 75. A crashed run's lease frees itself after an hour.

Output (example):
```
[SOURCE] Using local fallback data.        ← CloudWatch or generated mock can also be selected
[INFO] Ingestion complete
        Data source    : local
        Total events   : 10000
        Valid events   : 10000
        Invalid events : 0
[INFO] Running Decision Intelligence Layer...
[DECISION] Severity  : Low
[DECISION] Exposure  : $250,000.00
[DECISION] Actions   : 2 recommended
[SUCCESS] Pipeline executed successfully
```

### 4. Launch the dashboard

```bash
streamlit run dashboard/app.py
```

---

## Artifacts

After a successful run, `data/processed/` contains:

| File | Contents |
|---|---|
| `latest.json` | Atomic pointer to the most recently committed run |
| `runs/<run_id>/features.parquet` | Immutable engineered feature dataset for that run |
| `runs/<run_id>/metrics.json` | Ingestion, ML, and `decision_intelligence` snapshot for that run |
| `runs/<run_id>/manifest.json` | Run identity, source, input/config hashes, and SHA-256 of every artifact actually produced |
| `runs/<run_id>/supervised_model.joblib` | Trained risk classifier (if label variety sufficient) |
| `runs/<run_id>/unsupervised_model.joblib` | Isolation Forest anomaly detector |
| `rejected_events.json` | Schema-invalid events (if any; written by non-dry runs) |

The dashboard and API resolve these artifacts through `latest.json`; legacy flat
files are read only when no pointer exists. `metrics.json` structure (top-level keys):
```
ingestion • baseline • unsupervised • supervised •
label_provenance • supervised_evaluation • genai_summary • genai_status •
baseline_evaluation • model_selection • drift • attribution • triage_actions •
severity_weighted • impact_detail • decision_intelligence • run_metadata
```
Some analysis fields are conditional: model selection and attribution can be
skipped when the required training split/model is unavailable; drift reports a
warning when no reference snapshot exists.

`baseline_evaluation` scores **both** the deterministic rules and the
supervised classifier on the identical held-out test split, so the numbers
are directly comparable (the previous in-sample `baseline_vs_supervised`
metric was retired because it evaluated only the rules on training data).

`label_provenance` and `supervised_evaluation` describe the supplied label
source and distinguish agreement with those labels from validated
threat-detection accuracy. `model_selection` compares supported candidates
using chronological CV for reporting; logistic regression remains the served
model. `run_metadata` records pipeline version, git commit, dependency versions,
SHA-256 hashes of every `config/*.yaml`, `input_events_sha256` (content hash of
the validated events actually processed, for every source including live
CloudWatch), `raw_events_sha256` (raw file hash when one exists), duration, and
alert queue state. `--retrain` checks drift against the outgoing reference before
replacing it, and the old reference is archived under `reference_history/`. `alert_sent` is
not updated after delivery; consult the SQLite outbox for delivery status.
The `ingestion` block also reports duplicate counts.

---

## AWS IAM Requirements (CloudWatch mode)

The IAM user or role must have:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Action": "logs:DescribeLogGroups",
      "Resource": "*"
    },
    {
      "Effect": "Allow",
      "Action": "logs:FilterLogEvents",
      "Resource": "arn:aws:logs:*:*:log-group:CloudTrail/*"
    }
  ]
}
```
`DescribeLogGroups` does not support resource-level scoping; `FilterLogEvents`
can be scoped to the log-group ARN. Replace the example ARN pattern with the
specific log groups the deployment needs.

---

## Design Principles

| Principle | How it's applied |
|---|---|
| **No automated enforcement** | ML and decision layer are advisory only |
| **Controlled fallback** | Development: CloudWatch → local JSON → mock; production fails closed when enabled CloudWatch is unavailable or local input is missing |
| **Config over code** | Thresholds, multipliers, playbooks, and anomaly settings are YAML files |
| **Audience-aware outputs** | Same pipeline, four distinct stakeholder views |
| **Interpretable decisions** | Cost model and severity rules use explicit formulas, not ML |
| **Human-in-the-loop** | Confidence requires independently reviewed labels as well as adequate positive support and minority-class F1; current pipeline labels remain provisional |
| **Label provenance** | Mock labels use latent actor propensity; CloudWatch normalization derives labels by rules and local labels are source-provided. These labels are not independently adjudicated by default. |

---

## Testing & CI

```bash
pip install -r requirements-dev.txt
pytest
```

The suite (70+ tests) covers schema validation, ingestion dedup/fallback routing,
CloudTrail normalization, ML training/evaluation honesty, the decision layer,
config validation gates, and alerting. A regression test asserts that repeated
observable feature tuples carry mixed risk labels — i.e. the supervised target is
not a pure function of the features (label-leakage guard).

GitHub Actions runs compile checks, the config gate (`python -m decision.config_validation`),
pytest, a deterministic 500-event fixture-backed offline dry-run, and a Docker
build on every push/PR (`.github/workflows/ci.yml`).

---

## API, Scheduling & Retention

**API** (`api/main.py`, `uvicorn api.main:app --host 0.0.0.0 --port 8000`):
`/health` (readiness checks for the latest snapshot and history store),
`/brief/latest`, `/brief/{id}` (404 on unknown id), `/runs?limit=`,
`/export/csv`, `/export/pdf`. `/health` returns 503 until a snapshot and usable
history store exist. Every route except `/health` requires
`Authorization: Bearer <key>`; a missing key fails closed unless
`APP_ENV=development` is set explicitly (unset means production), which permits
unauthenticated data access. The runs limit is bounded to 1–200.

**PostgreSQL for several instances.** SQLite is the default and fine for one
host. To run the scheduler, API and dashboards as separate instances on one
database, start the bundled PostgreSQL (`POSTGRES_PASSWORD` in `.env`, then
`docker compose --profile postgres up -d db`) and set
`AI_TELEMETRY_DB_URL=postgresql://tip:<password>@db:5432/tip`. Tables are created
on first use. The run lease, idempotent checkpoints and incident triage are
single-statement updates, so concurrent instances cannot double-process or
overwrite each other; CI runs `tests/test_postgres.py` against PostgreSQL 16.

**Single sign-on for the dashboard.** Add Streamlit's OIDC settings to
`.streamlit/secrets.toml` and password login switches off:

```toml
[auth]
redirect_uri = "https://tip.example/oauth2callback"
cookie_secret = "<long random string>"
client_id = "tip-dashboard"
client_secret = "<from your identity provider>"
server_metadata_url = "https://idp.example/.well-known/openid-configuration"
```

Roles come from an ID-token claim, mapped in the `oidc` block of
`config/roles.yaml` (default claim `groups`; first match wins; unmapped users get
no access).

**Scheduler** (`scripts/scheduler.py` + `config/scheduler.yaml`): a plain loop
(`interval_hours`, `run_on_start`) that runs `run_pipeline.py` and then
`python -m detection.run`; one failing does not skip the other. After immutable
artifact and history publication, the pipeline commits processed event IDs and a
monotonic watermark together. `source_router` reads that watermark and applies a
configurable overlap window. Oversized queries fail closed; durable page-token
resume and live AWS catch-up validation remain open.

**Retention** (`scripts/prune.py` + `config/retention.yaml`): `history_days`
prunes history and source-event database records; `processed_days` prunes old
run snapshots and stale staging artifacts while preserving the latest snapshot.
`raw_days` is configured but currently unused. Run the pruner on a schedule.

---

## Ops Runbook

```
1. python scripts/run_pipeline.py --offline --dry-run --skip-alerts  # smoke
2. python scripts/run_pipeline.py --offline                           # real run
3. streamlit run dashboard/app.py                                      # dashboard :8501
4. uvicorn api.main:app --host 0.0.0.0 --port 8000                    # API :8000
5. python scripts/scheduler.py                                         # only when scheduler.enabled is true
6. python scripts/prune.py                                             # retention (cron)
```

By default, `docker compose up` starts the dashboard and API. The pipeline
service is behind the `scheduler` Compose profile and `scheduler.enabled` is
false in `config/scheduler.yaml`; to run it, enable the scheduler in that file
and start the profile with `docker compose --profile scheduler up`. Compose
services define their own health checks. The Docker image has no image-level
`HEALTHCHECK` instruction.
