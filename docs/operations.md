# Operations

Configuration, deployment, access and upkeep.

## Configuration

Policy lives in `config/*.yaml`, with no secrets. Check it with
`python -m decision.config_validation`. Secrets and deployment settings are environment
variables.

**Who reads `.env`:** Docker Compose services (except the demo) and `scripts/run_pipeline.py`.
The dashboard, API, detection and proxy do not load it when you start them yourself, so set
variables in the shell first:

```powershell
$env:APP_ENV = "development"
```

```bash
export APP_ENV=development
```

| Variable | Used by | Purpose |
|---|---|---|
| `APP_ENV` | All | Only an explicit `development` enables the open API, default dashboard passwords, and local or mock data. Unset or anything else is production, which fails closed |
| `DASH_PASS_OPERATOR`, `DASH_PASS_ANALYST`, `DASH_PASS_EXECUTIVE`, `DASH_PASS_ADMIN` | Dashboard | Passwords for the four users. Required in production without SSO |
| `OIDC_ISSUER`, `OIDC_AUDIENCE` | API | Accept only JWTs from this issuer for this audience. Recommended in production |
| `API_KEY` | API | Shared bearer key. Required in production without OIDC; ignored once `OIDC_ISSUER` is set |
| `AI_TELEMETRY_DB_URL` | All | `postgresql://...` to share one database. Overrides the SQLite path |
| `AI_TELEMETRY_DB_PATH` | All | SQLite file, default `data/history.db` |
| `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, `AWS_SESSION_TOKEN`, `AWS_DEFAULT_REGION` | Pipeline | CloudWatch access |
| `CLOUDWATCH_LOG_GROUP` | Pipeline | Default `CloudTrail/DefaultLogGroup` |
| `ALERT_WEBHOOK_URL` | Pipeline, detection | Alert target, `https://` only |
| `GOOGLE_API_KEY`, `GOOGLE_GENAI_MODEL` | Pipeline, dashboard | Gemini narratives; templates without a key |
| `POSTGRES_PASSWORD` | Compose `db` | Password for the bundled PostgreSQL |
| `TIP_USER` | Compose | Linux only: the `user:group` IDs the containers run as. See [Docker Compose](#docker-compose) |
| `TIP_CLOUD_LOG_KEY`, `TIP_CLOUD_LOG_KEY_ID` | Pipeline, detection | Sign the cloud evidence log. The key is required in production: the pipeline stops without it. The ID defaults to `cloud` |
| `TIP_CLOUD_EVIDENCE` | Pipeline, retention | Cloud evidence folder, default `data/cloud_evidence` |
| `TIP_*` | Proxy, detection | See [agent security](agent-security.md#1-run-the-proxy) |

## Docker Compose

| Command | Starts |
|---|---|
| `docker compose up demo` | The seeded demo on :8501, in its own volume. No `.env` needed |
| `docker compose up` | Dashboard :8501 and API :8000. Needs `.env` |
| `docker compose --profile scheduler up` | The same plus the scheduler. Enable it in `config/scheduler.yaml` first, or the container restarts in a loop |
| `docker compose --profile postgres up -d db` | PostgreSQL 16 |

Services share `./data` and default to production mode. `config/` and `blueprints/` are copied
into the image, so add `--build` after editing them. The demo and the normal dashboard
both use port 8501, so run one at a time. Proxies run beside the agent, not in Compose;
write their log to `data/agent_events/` so detection finds it.

**On Linux,** the containers must be able to write to `./data`. Run them as yourself, once, before the
first start:

```bash
mkdir -p data && echo "TIP_USER=$(id -u):$(id -g)" >> .env
```

Ports are open to this machine only. To let others in, put a reverse proxy with HTTPS on the same host;
password login has no limit on guesses, so prefer [single sign-on](#dashboard-access) there.

The image's default command is an offline pipeline run, which needs `APP_ENV=development`.

## Dashboard access

```bash
streamlit run dashboard/app.py
```

| Page | Roles |
|---|---|
| Home, History | All |
| Operations | operator, analyst, admin |
| Security, Technical, Agent Activity | analyst, admin |
| Executive | executive, admin |

Within Agent Activity, the `scopes` block of `config/roles.yaml` says which roles may export an incident
(`tip:export`) or triage it (`tip:triage`): analyst and admin. Other roles only read.

**Passwords.** Users are `operator`, `analyst`, `executive` and `admin`. With
`APP_ENV=development` and no password set, each is `<user>123`.

**Single sign-on.** Add this to `.streamlit/secrets.toml` and password login switches off.
Never commit the file.

```toml
[auth]
redirect_uri = "https://tip.example/oauth2callback"
cookie_secret = "<long random string>"
client_id = "tip-dashboard"
client_secret = "<from your identity provider>"
server_metadata_url = "https://idp.example/.well-known/openid-configuration"
```

Roles come from an ID-token claim (default `groups`), mapped in the `oidc` block of
`config/roles.yaml`. The first match wins; users with no match get no access.

## API

```bash
uvicorn api.main:app --host 127.0.0.1 --port 8000
```

| Route | Scope |
|---|---|
| `GET /health` | Public. 503 until there is a completed run and a working database |
| `GET /brief/latest`, `GET /brief/{run_id}`, `GET /runs?limit=1..200` | `tip:read` |
| `GET /entities`: agents and AWS principals with findings, worst first | `tip:read` |
| `GET /incidents?entity=&status=&page=&size=`, `GET /incidents/{id}` | `tip:read` |
| `GET /findings?entity=&page=&size=`, `GET /findings/{id}`, `GET /findings/{id}/evidence` | `tip:read` |
| `GET /export/csv`, `GET /export/pdf`, `GET /export/incidents/{id}` | `tip:export` |
| `POST /incidents/{id}/status` with `{"status", "reason"}` | `tip:triage` |
| `POST /incidents/{id}/severity` with `{"severity", "reason"}` | `tip:triage` |

`status` can also be `active`: open or investigating. Pages start at 0 and hold up to 500 rows. A change that
isn't allowed from the incident's current status, or lacks its reason, returns 409.

Send `Authorization: Bearer <token>`. With OIDC, the token must carry the route's scope. With
only `API_KEY`, the one key opens every route except triage: the history has to record who made a
change, and a shared key can't say. With neither, production returns 503 and development is open.

## PostgreSQL

SQLite suits one host. To run the scheduler, API and dashboards as separate instances, set
`POSTGRES_PASSWORD`, start the `db` service, and set:

```
AI_TELEMETRY_DB_URL=postgresql://tip:<password>@db:5432/tip
```

An empty database is built on first use. Existing SQLite data is not copied to PostgreSQL. The run lease,
checkpoints and triage are single-statement updates, so instances cannot overwrite each
other. Run artifacts and agent logs are still files, so instances also need a shared `data/`.

## Upgrading the database

After an update that changes the schema, TIP refuses to write until you upgrade, and says so. It also
refuses when the database is newer than the code.

1. Stop every TIP process: dashboard, API, scheduler, pipeline and detection. Proxies can keep running.
2. Back up the database: the `history.db` file with its `-wal` and `-shm` files, or `pg_dump`.
3. Upgrade the database that `AI_TELEMETRY_DB_URL` or `AI_TELEMETRY_DB_PATH` points to:

```bash
python -m reporting.migrations
```

An interrupted upgrade changes nothing; run it again. To go back to older code, restore the backup.

## Cloud evidence

Each pipeline run that reads CloudWatch also stores every CloudTrail event, once, in a signed log under
`data/cloud_evidence/<key id>/` and indexes it in the database. Mock data and local files
never go there. Set two secrets first: `TIP_CLOUD_LOG_KEY` signs the log, and `TIP_EVIDENCE_KEY` turns AWS
access-key IDs into digests, because the raw IDs are never stored.

The first run after an upgrade stores only what its CloudWatch window covers. To change the signing key, set a
new ID and secret together and add the old pair to `TIP_PREVIOUS_LOG_KEYS`.

If today's file is damaged, storage stops until you restore it, or move it and its `.chain` away and accept
the loss:

```bash
python -m detection.run --log data/cloud_evidence --acknowledge-missing cloud/2026-12-01.jsonl "disk failure"
```

## Scheduler

`python scripts/scheduler.py` runs the pipeline, agent detection, cloud detection and correlation, in that
order, every `interval_hours`. One failing does not skip the others, and sends one alert a day for as long as it
fails. Configure it in
`config/scheduler.yaml`: it ships with `enabled: false` and `interval_hours: 6`. Agent
findings appear only when detection runs, so set it to 1 to match the published detection
times.

If you make the interval longer than 6 hours, raise `pending_deadline_hours` in `config/cloud_detection.yaml` to
at least twice the interval, or slow agent logs will look like unknown sessions.

## Agent and cloud incidents

Two programs can group findings into incidents. A setting in the database says which one owns them:

| Owner | Groups | The other one |
|---|---|---|
| `detection` (default) | Agent findings | `correlation.run` rehearses in the `shadow_*` tables and sends nothing |
| `correlation` | Agent and cloud findings | `detection.run` stores findings and leaves incidents alone |

Let the rehearsal run for a while, then compare `shadow_incidents` with `incidents`, and `shadow_alert_keys`
(alerts it would have sent) with `alert_outbox`. To switch, or switch back:

```bash
python -m correlation.owner correlation
python -m correlation.owner detection
python -m correlation.owner               # shows the owner
```

A switch waits for a run in progress and repeats no alert. The first run after it alerts on cloud findings that
were already stored. After switching back, incidents with cloud findings stay as they are.

`python -m cloud_detection.run` prints how many AWS sessions still wait for their agent, how long the oldest
has waited, and how many are claimed by two agents.

## Retention

Run `python scripts/prune.py` on a schedule; nothing prunes automatically. Limits are in
`config/retention.yaml`:

| Setting | Default | Removes |
|---|---|---|
| `history_days` | 365 | Run history, triage, findings, baseline hours, daily agent logs and daily cloud evidence |
| `processed_days` | 60 | Old run directories, never the latest |
| `raw_days` | 90 | Old files in `data/raw`, never the current cache |

Delivered alerts expire after `sent_alert_days` (90 by default). A failed alert is retried in every
cycle for 7 days, then marked `exhausted` with a warning in the log. Pending, failed,
and exhausted deliveries are retained for audit. Detection drains the outbox even
when no incident changes. A delivery can be retried after an interrupted attempt.
Webhook receivers should honor its idempotency key.

Closed incidents and their status history expire after `history_days`. Active
incidents and their findings, learned tool hashes, and tool sequences are retained.

A daily agent log is kept or removed as a whole, together with its indexed events. It stays while an
open or investigating incident uses any of its events. Removals are recorded, so detection reports any
other log file that disappears. If you moved or lost one yourself, for example after restoring a backup,
record why:

```bash
python -m detection.run --acknowledge-missing 2026-12-01.jsonl "moved to cold storage"
```

Agent sessions expire too, unless a stored cloud event still names one.

The activity page shows pages from the detector's
indexed events for the selected agent and UTC interval. Run detection to index
new activity. Current shards are reverified each run, and the detector resumes parsing after the trusted checkpoint. Closed shards with unchanged
file metadata are reverified daily, or immediately with `python -m detection.run --full-verify`.

To enforce repository checks on `main`, configure a GitHub ruleset requiring
the `test` and `windows-agent` jobs. Worktree changes alone cannot turn on a
hosted ruleset.

## Routine checks

| Check | Command |
|---|---|
| Config is valid | `python -m decision.config_validation` |
| Pipeline works, nothing written | `python scripts/run_pipeline.py --offline --dry-run --skip-alerts` (development, with a local file) |
| Database is up to date | `python -m reporting.migrations` (does nothing if it is) |
| Agent log is intact | `python -m ingestion.agent_events verify` |
| Index new events without running the detectors | `python -m detection.run --index-only` |
| API is ready | `curl http://localhost:8000/health` |

| Symptom | Cause |
|---|---|
| `production fallback to cached or mock data is disabled` | `APP_ENV` is not `development` and CloudWatch was unavailable or the fetch failed |
| Dashboard rejects `analyst123` | `APP_ENV=development` is not set in the shell that started it |
| `[BUSY]`, exit code 75 | Another run holds the lease; it frees itself within 15 minutes of a crash |
| `TIP_CLOUD_LOG_KEY is required in production` | See [cloud evidence](#cloud-evidence) |
| `does not match its hash chain` | The log was edited, or `TIP_LOG_KEY` differs between writer and verifier |
