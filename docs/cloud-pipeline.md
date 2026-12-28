# Cloud telemetry pipeline

The original half of TIP. It turns cloud activity logs into one decision (a severity, an
estimated exposure and a runbook) shown four ways, for Operations, Security, Executive and
Engineering. Rules and YAML make the decision; ML supports it; nothing is auto-enforced.

```mermaid
flowchart LR
  S[CloudWatch or local file] --> V[Validate, dedupe]
  V --> R[Rules and YAML policy]
  V --> M[Supporting ML]
  R --> D[Severity, exposure, runbook]
  M -. advisory .-> D
  D --> O[Operations]
  D --> Q[Security]
  D --> E[Executive]
  D --> G[Engineering]
```

```bash
python scripts/run_pipeline.py            # CloudWatch if reachable, else local or mock data
python scripts/run_pipeline.py --offline  # skip CloudWatch
```

| Flag | Effect |
|---|---|
| `--offline` | Skip CloudWatch. Needs `APP_ENV=development`, unless CloudWatch is disabled in its config |
| `--dry-run` | Compute everything, write nothing. Needs an existing local file if CloudWatch is not used |
| `--skip-alerts` | Do not queue or send webhooks |
| `--retrain` | Replace the drift reference, after checking drift against the old one and archiving it |
| `--output-dir` | Write artifacts somewhere other than `data/processed` |
| `--json-logs` | Structured logs |

Only one run per database at a time. A second one prints `[BUSY]` and exits with code 75. A
running pipeline renews its lease every 5 minutes; a crashed one frees it within 15. A run
that loses its lease publishes nothing.

## Data sources

| Order | Source | Development | Production |
|---|---|---|---|
| 1 | CloudWatch Logs (CloudTrail) | Used if reachable | Required, unless disabled |
| 2 | `data/raw/telemetry_logs.json` (your file, or the last CloudWatch fetch) | Fallback | Only if CloudWatch is disabled |
| 3 | Generated mock data | Fallback | Never |

"Production" is any `APP_ENV` other than `development`. There, an unreachable CloudWatch, or
one that returns no events, stops the run instead of substituting other data. Disable
CloudWatch with `enabled: false` in `config/cloudwatch.yaml`. The dashboard labels every page
with the source in use.

Ingestion fails loudly: invalid time windows, malformed watermarks and unreadable state raise
errors. When more than `max_events` new events wait, a run takes the oldest part, says so, and
the next run continues from there; raise the limit if that keeps happening. Every CloudWatch record ends up
accepted, rejected with a reason, or counted as a duplicate. Fetches resume from a saved
watermark with a 10-minute overlap, and event ids already processed are skipped.

### AWS permissions

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {"Effect": "Allow", "Action": "logs:DescribeLogGroups", "Resource": "*"},
    {
      "Effect": "Allow",
      "Action": "logs:FilterLogEvents",
      "Resource": "arn:aws:logs:*:*:log-group:CloudTrail/*"
    }
  ]
}
```

`DescribeLogGroups` cannot be scoped to a resource. Narrow the second ARN to your log group.

### Event schema

CloudTrail records are normalized to this shape; local files must already use it.

```json
{
  "event_id": "string (UUID)",
  "timestamp": "ISO-8601 UTC",
  "event_type": "auth | iam_change | api_call",
  "actor_type": "human | service",
  "actor_id": "string",
  "source_ip": "string",
  "region": "string",
  "resource_type": "string",
  "action": "string (CloudTrail eventName or mock action)",
  "risk_level": "low | medium | high",
  "metadata": {
    "policy_scope": "read | write | admin",
    "resource_count": "integer",
    "login_success": "boolean"
  }
}
```

## The decision

**Severity** (`config/severity_thresholds.yaml`), first match wins:

| Level | When |
|---|---|
| Critical | High-risk events ≥ 20% |
| High | High-risk events ≥ 10% |
| Moderate | Admin-scope activity ≥ 20% |
| Low | Everything else |

**Exposure** (`config/impact_model.yaml`) multiplies a base incident cost by factors for
high-risk share, anomaly rate, volume and admin activity, then caps the result per severity
so a Low run cannot headline a large loss. It comes with a ±25% range. The multipliers are
heuristics, not calibrated losses.

**Actions** come from `config/playbooks.yaml` by severity. Operators mark each one done or
skipped on the Operations page.

## What the ML does and doesn't claim

- Isolation Forest supplies the anomaly rate. It does not set the severity: it learns from the
  start of each batch, so later events look unusual even in routine traffic. Logistic regression is the risk classifier;
  other models are compared for reporting only.
- Rules and classifier are scored on the same chronological held-out split.
- Labels come from rules or the mock generator and are not independently reviewed, so the
  brief reports *agreement with supplied labels*, not detection accuracy, and its confidence
  stays "Provisional". The agent track is where detection is
  [measured against ground truth](eval-results.md).
- Drift (PSI, KS, label rate) is checked against a saved reference.

## Outputs

`data/processed/latest.json` points at the newest complete run; the dashboard and API read
through it. Each run is an immutable directory, `runs/<run_id>/`:

| File | Contents |
|---|---|
| `metrics.json` | Ingestion, rules, ML, drift, the brief, and run metadata |
| `features.parquet` | Engineered features |
| `manifest.json` | Run identity, source, config and input hashes, SHA-256 of every artifact |
| `supervised_model.joblib` | Risk classifier, when the labels have enough variety |
| `unsupervised_model.joblib` | Isolation Forest |

The exposure point estimate and upper end of its sensitivity range obey the same severity cap.

Schema-invalid events go to `data/processed/rejected_events.json`.

**Executive narrative.** With `GOOGLE_API_KEY` set, Gemini writes it; otherwise a template
does. Either way the page names the source and warns if the text disagrees with the brief's
severity or exposure. The History page tracks the share written by Gemini, consistency,
latency and fallback reasons, along with how often each recommended action was done or
skipped and why. Narrative text is not stored.

## Alerting

When severity reaches `min_severity` (default High) in `config/alerts.yaml`, the run queues
an alert in the database and tries to deliver it. Failed deliveries retry on later runs and
never fail the pipeline.

- Set the target with `ALERT_WEBHOOK_URL` or `webhook_url`. Payload formats: `slack`
  (default), `teams`, `pagerduty`, `generic`.
- The URL must be `https://` and resolve only to public addresses; the connection is pinned
  to the checked address.
- Delivery status lives in the outbox table. `run_metadata.alert_status` in `metrics.json` is
  the state before delivery, and `alert_sent` there is always `null`.
