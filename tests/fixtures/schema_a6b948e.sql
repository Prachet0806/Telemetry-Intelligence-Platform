-- Schema of a database last used by commit a6b948e, dumped from one that code created.
CREATE TABLE agent_verified_events(
    log_path TEXT NOT NULL, event_id TEXT NOT NULL, agent_id TEXT NOT NULL, event_time TEXT NOT NULL,
    event_type TEXT NOT NULL, payload TEXT NOT NULL, PRIMARY KEY(log_path, event_id));
CREATE INDEX agent_verified_events_by_agent
    ON agent_verified_events(log_path, agent_id, event_time, event_id);
CREATE INDEX agent_verified_events_by_time
    ON agent_verified_events(log_path, event_time, event_id);
CREATE TABLE agent_log_checkpoints(
    file_path TEXT PRIMARY KEY, identity TEXT NOT NULL, event_count INTEGER NOT NULL,
    rejected_count INTEGER NOT NULL, checked_at TEXT NOT NULL,
    line_count INTEGER NOT NULL, chain_head TEXT NOT NULL);
CREATE TABLE agent_integrity_incidents(
    incident_id TEXT PRIMARY KEY, log_path TEXT NOT NULL, problem TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL);
CREATE TABLE agent_detection_mutex(id INTEGER PRIMARY KEY);
CREATE TABLE agent_events_processed(
    event_id TEXT PRIMARY KEY, processed_at TEXT NOT NULL);
CREATE TABLE agent_findings(
    finding_id TEXT PRIMARY KEY, rule_id TEXT NOT NULL, rule_version TEXT NOT NULL,
    title TEXT NOT NULL, severity TEXT NOT NULL, confidence TEXT NOT NULL,
    agent_id TEXT NOT NULL, reason TEXT NOT NULL, blueprint_version TEXT,
    execution_ids TEXT NOT NULL, evidence_event_ids TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, detected_at TEXT NOT NULL);
CREATE TABLE agent_tool_definitions(
    server_id TEXT NOT NULL, tool TEXT NOT NULL, sha256 TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, PRIMARY KEY(server_id, tool));
CREATE TABLE agent_rate_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE agent_read_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE agent_bulk_record_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, records INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE agent_bulk_call_buckets(
    agent_id TEXT NOT NULL, bucket_start TEXT NOT NULL, calls INTEGER NOT NULL,
    PRIMARY KEY(agent_id, bucket_start));
CREATE TABLE agent_finding_evidence_counts(
    finding_id TEXT PRIMARY KEY, evaluated_count INTEGER NOT NULL);
CREATE TABLE agent_exec_state(
    agent_id TEXT NOT NULL, scope TEXT NOT NULL, execution_id TEXT NOT NULL,
    last_tool TEXT NOT NULL, last_time TEXT NOT NULL, reads TEXT NOT NULL,
    PRIMARY KEY(agent_id, scope, execution_id));
CREATE TABLE agent_failure_state(
    event_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, event_time TEXT NOT NULL,
    server_id TEXT NOT NULL, tool TEXT NOT NULL, scope TEXT NOT NULL, execution_id TEXT NOT NULL);
CREATE TABLE agent_baseline_meta(
    key TEXT PRIMARY KEY, value TEXT NOT NULL);
CREATE TABLE agent_baseline_audit(
    id INTEGER PRIMARY KEY AUTOINCREMENT, run_at TEXT NOT NULL, baseline_version TEXT NOT NULL,
    bucket_minutes TEXT NOT NULL, events_learned INTEGER NOT NULL, events_excluded INTEGER NOT NULL,
    exclusions TEXT NOT NULL, note TEXT NOT NULL);
CREATE TABLE agent_bigrams(
    agent_id TEXT NOT NULL, a TEXT NOT NULL, b TEXT NOT NULL, count INTEGER NOT NULL,
    PRIMARY KEY(agent_id, a, b));
CREATE TABLE agent_executions(
    agent_id TEXT NOT NULL, execution_id TEXT NOT NULL, first_seen TEXT NOT NULL,
    PRIMARY KEY(agent_id, execution_id));
CREATE TABLE agent_incident_mutex(id INTEGER PRIMARY KEY);
CREATE TABLE agent_incidents(
    incident_id TEXT PRIMARY KEY, agent_id TEXT NOT NULL, status TEXT NOT NULL,
    severity TEXT NOT NULL, title TEXT NOT NULL, opened_at TEXT NOT NULL,
    first_seen TEXT NOT NULL, last_seen TEXT NOT NULL, alerted_severity TEXT);
CREATE TABLE agent_incident_findings(
    finding_id TEXT PRIMARY KEY, incident_id TEXT NOT NULL);
CREATE TABLE agent_incident_history(
    id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id TEXT NOT NULL, old_status TEXT,
    new_status TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);
CREATE TABLE runs(
    run_id TEXT PRIMARY KEY, timestamp TEXT, severity TEXT,
    exposure REAL, anomaly_rate REAL, high_risk_pct REAL,
    total_events INTEGER, brief_json TEXT);
CREATE TABLE watermark(
    source TEXT PRIMARY KEY, last_event_time TEXT);
CREATE TABLE source_events(
    source TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT,
    first_seen_at TEXT NOT NULL, PRIMARY KEY(source,event_id));
CREATE TABLE source_rejects(
    source TEXT NOT NULL, event_id TEXT NOT NULL, event_time TEXT, reason TEXT NOT NULL,
    first_seen_at TEXT NOT NULL, PRIMARY KEY(source,event_id));
CREATE TABLE run_lease(
    name TEXT PRIMARY KEY, holder TEXT NOT NULL, expires_at TEXT NOT NULL);
CREATE TABLE narrative_events(
    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT, generated_at TEXT NOT NULL,
    source TEXT NOT NULL, fallback_reason TEXT, model TEXT, latency_ms INTEGER,
    severity_ok INTEGER NOT NULL, exposure_ok INTEGER NOT NULL);
CREATE TABLE triage(
    run_id TEXT, action_id TEXT, title TEXT, owner TEXT, priority TEXT,
    status TEXT DEFAULT 'open', updated_at TEXT,
    PRIMARY KEY (run_id, action_id));
CREATE TABLE triage_events(
    event_id INTEGER PRIMARY KEY AUTOINCREMENT, run_id TEXT NOT NULL,
    action_id TEXT NOT NULL, old_status TEXT NOT NULL, new_status TEXT NOT NULL,
    actor TEXT NOT NULL, reason TEXT NOT NULL, changed_at TEXT NOT NULL);
CREATE TABLE alert_outbox(
    run_id TEXT PRIMARY KEY, brief_json TEXT NOT NULL, status TEXT NOT NULL,
    attempts INTEGER NOT NULL DEFAULT 0, created_at TEXT NOT NULL,
    updated_at TEXT NOT NULL, last_error TEXT);
INSERT INTO agent_detection_mutex VALUES(1);
INSERT INTO agent_incident_mutex VALUES(1);
