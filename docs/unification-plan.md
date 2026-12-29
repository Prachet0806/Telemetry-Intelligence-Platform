# Unification plan: review and gated implementation plan

Review of the "Telemetry Intelligence Platform — Unified Implementation Plan" against the code
at `a6b948e`, then a rebuilt milestone plan where each gate has a pass/fail check.

---

## Part 1: Gaps and weaknesses

### A. The plan assumes code that does not exist yet

The plan often says "preserve existing" for behaviour that is not in the repo. That hides how much
is new work, and it makes the "preserve" acceptance criteria impossible to meet.

| Plan says | What the code has |
|---|---|
| "Preserve `resource_count > 25`" (CLD-001) | No CLD detectors exist. `resource_count > 20` is one term in `_derive_risk_level` (`ingestion/cloudwatch_normalizer.py:118`), the **ML label** heuristic, not a detector. |
| "Existing service-actor condition" (CLD-002) | Same: `actor_type == "service"` adds +1 to the label score. Nothing fires on it. |
| `cloud_verified_events`, cloud evidence log, "cloud detector severity column" | None of these exist. The cloud side is a batch ML pipeline (`scripts/run_pipeline.py`) with a run watermark. |
| "Keep cloud run-level triage separate" | Exists: `decision/triage_store.py` (per run/action). This one is real. |
| `tip:triage` alongside `tip:read` / `tip:export` | The API has only read/export endpoints (`api/main.py`). No incident endpoints, no notes feature. Triage happens only in the dashboard, behind `config/roles.yaml` roles, not scopes. |
| `detection.run` calls `correlate()` and `_alert()` | True (`detection/run.py:150-151`). |
| `Observer.http_session()` bug | Confirmed: it builds a new `Observer` without `host_session` (`ingestion/mcp_proxy.py:168`), so every Streamable HTTP session loses its host session. |

**Fix:** Rewrite sections 7–8 as greenfield work. Don't reuse the label heuristics as detectors
(see B4).

### B. Contract gaps that will cause defects

1. **Severity vocabulary collides with alert identity.** Agent findings and incidents use
   `low/medium/high` (`detection/incidents.py:37`). `alerted_severity` stores `'medium'`, and the
   outbox key is `INC-…-<gen>-<severity>` in lowercase rule severity (`detection/run.py:320`).
   The plan's canonical scale is `Low/Moderate/High/Critical`. If canonical values are stored in
   `alerted_severity` or used in the key, every historical incident re-alerts. `mark_alerted` also
   hard-codes `high > medium` (`incidents.py:217-219`) and has no idea what `critical` is.
   **Resolved in D7:** keep the stored values, add `critical`, and map to display names only.

2. **Incident IDs come from the finding ID.** `INC-` + sha256(`finding_id`)[:10] (`incidents.py:94`).
   If canonical findings assign new `finding_id`s, IDs change on replay. **Contract needed:** the
   canonical `finding_id` for agent findings is the existing `agent_findings.finding_id`, unchanged.

3. **Movement history would break reopen and generation logic.** Reopen compares
   `detected_at >= MAX(changed_at)` over all of `agent_incident_history` (`incidents.py:133-137`).
   Generation is the `MAX(id)` of reopen rows. If re-attribution writes "moved" rows into that
   table, a late cloud finding no longer reopens a resolved incident. **Contract needed:** put
   movement and link records in their own table, or add a `kind` column and filter both queries on
   `kind='status'`.

4. **Cloud detectors from label features bring back circularity.** The normalizer adds jitter to
   the label to break label/feature circularity (`cloudwatch_normalizer.py:124`). A CLD-002/003
   built from the same conditions creates findings that correlate with the ML label by
   construction. Any "ML + rule agree" metric would then be inflated. **Contract needed:** cloud
   rules work on raw CloudTrail fields (`eventName`, `requestParameters.policyArn`,
   `userIdentity`), never on `risk_level` or the label.

5. **"Untriaged" is undefined.** Section 4 moves a finding only from an "open and untriaged"
   incident. `set_status`'s check-then-update guards status only. A human can add context without
   changing status, and an incident reopened by detection is `open` but was triaged before.
   **Definition:** untriaged means `status='open'` and no history row with an actor other than
   `detection`/`correlation`. Run the move as one compare-and-set:
   `UPDATE … WHERE incident_id=? AND status='open' AND NOT EXISTS(human history)`, checking
   `rowcount`.

6. **`agent_incidents.agent_id` is `NOT NULL`.** Principal-scoped incidents have no agent. You
   need an `entity_id` column plus an entity naming scheme, and the plan defines neither.
   **Resolved in D11**, using the issuer role ARN. Session ARNs carry the session name and would
   create one entity per session.

7. **Severity re-alert after a move.** A finding moved into an agent incident can raise that
   incident's severity, so a second alert fires for evidence that was already alerted on the
   principal incident. That may be the right outcome, but the plan never decides it.
   **Decide in M0:** a move re-alerts only if the target incident's severity actually increases,
   and the alert names the source incident.

8. **Time semantics are mixed.** Correlation windows should use event time
   (`event_time` / `event_time_utc`). Reopen uses `detected_at`. A CLD-004 raised when a pending
   lookback expires has `detected_at` = lookback expiry but an event time from hours earlier. Spell
   out which timestamp each rule uses.

9. **CloudTrail latency vs schedules.** CloudTrail-to-CloudWatch delivery is typically minutes,
   and sometimes longer. The scheduler runs the cloud pipeline and then agent detection every 6 h
   (`config/scheduler.yaml`). If the pending period is too short, CLD-004 fires for sessions whose
   start event simply hasn't been indexed yet. No default is given. **Resolved in D2 and D10.**

10. **CLD-004 "bound role, no SourceIdentity → immediate" will flag legitimate humans.**
    Break-glass access, CI and operators often assume the same role. Unless the binding declares
    the role **exclusive** to the agent, this is a false-positive generator. **Resolved in D6.**

11. **Session-start event details are left open.** The required fields `execution.session_id` and
    `execution_id` need values. Each proxy (one per MCP server) will emit its own session-start
    for the same `H`, so one host session produces N events. Duplicates are fine for
    `(agent_id, host_session)` uniqueness but must not count as executions. Existing detectors
    count events (`execution_count`, `calls_per_execution`, bigrams, AGT-006 volume) and must
    ignore the new type. Logs written before this change have no session-start events. Their
    `host_session` values were signed with the shared key, so they can't create trusted mappings
    (D1). Tool events signed with a per-agent key can.

12. **Session-name validation is in tests only.** Test 13 checks character and length rejection,
    but no contract names the rule. AWS allows `RoleSessionName` and `SourceIdentity` of
    2–64 characters from `[\w+=,.@-]`. `validate_agent_event` only checks that `host_session` is
    non-empty (`agent_events.py:251`). **Resolved in D6.**

13. **PostgreSQL is not mentioned.** `reporting/db.py` runs both SQLite and Postgres, with Postgres
    tested in CI. The migration framework, mutexes (`UPDATE …_mutex` row-lock pattern), and the
    compare-and-set moves must work on both. Every module also runs `CREATE TABLE IF NOT EXISTS`
    on connect, so the framework must own those schemas. Otherwise old DDL re-creates retired
    tables.

14. **Retention already violates the plan's own rule.** `prune.py` deletes `agent_findings` and
    `agent_verified_events` by age, whether or not an active incident references them
    (`scripts/prune.py:26-36, 165`), and then cascades to incident links. M4 is too late. Every
    table added in M1–M3 (`agent_sessions`, cloud evidence index) would be age-pruned, or never
    pruned, until then. **Ship each table's retention rule with that table.** Fix the existing
    active-incident gap in M0.

15. **ML reading from the evidence log changes ML input.** Section 7 says production ML reads
    from the evidence log through its own mark. Today it processes the fetched batch. Switching
    can change windowing and dedup, and so features. The M1 equivalence test runs on fixtures
    only. **Gate:** use a replay of a real stored batch through both paths.

16. **The trust model is implicit.** `agent_sessions` comes from hash-chained logs. The mapping is
    only as trustworthy as the log key and the launcher. The threat model should state that a party
    holding `TIP_LOG_KEY` and AWS credentials for the role can forge an attribution, and that the
    agent itself must not hold the log key.

### C. Structural weaknesses

- **Test-first ordering.** Acceptance tests in M0 step 3 come before the contracts in step 4. They
  will encode guessed interfaces and get rewritten. Write them after the contracts.
- **M4 is overloaded** (15 items). It has no intermediate gate and no rollback. The ownership
  cutover (`detection.run` stops alerting, `correlation.run` starts) is one switch and needs a
  flag. Otherwise a half-deployed state double-alerts or stops alerting.
- **The external spike blocks everything.** M0.1 needs a real AWS account with
  `sts:SetSourceIdentity`. The plan says "validated or recorded as unsupported" but never says
  what happens downstream if SourceIdentity is unsupported. **Answer:** G0 is a go/no-go
  with a defined fallback.
- **Undefined detector:** CLD-005 ("unusual role/session behaviour against the baseline") has no
  contract, data, or test. Move it to later work.
- **Over-engineering to cut:** per-detector detection marks (one cloud-detection mark plus
  idempotent finding upserts is enough, as the agent side does with `agent_events_processed`);
  investigation notes (new feature, not unification); section 17's LOC estimates and the
  "15,245 lines" figure, which carry no decision.
- **No observability for the new failure modes:** pending-attribution backlog size, its oldest age,
  correlation run duration, ambiguous-mapping count. Without these, a broken session index looks
  like silence.
- **Roadmap conflict.** `ROADMAP.md` ranks slow harvest and wider live coverage first. This plan
  doesn't change the agent detectors, so state explicitly that it runs alongside them or after
  them. Don't leave it implied.

---

## Part 1b: Design decisions

These settle the points raised in the later reviews and replace any earlier wording. Gates in
Part 2 refer to them as **D1–D12**. "Probed" means the behaviour was reproduced against the
current code in a scratch directory.

### D1 — Log keys and session trust

*Code today:* log files are HMAC-chained under `TIP_LOG_KEY`. All proxies share that key, so any
of them can claim any `agent_id`. A daily file also accepts only one key: a second key is refused
with "Log uses a different key" (probed), and the proxy only prints that error, so its events
would be lost. Per-agent keys therefore need separate files.

**Decision:**
- **One key id, one agent.** `config/log_keys.yaml` maps each key id to a single `agent_id` and a
  `status` (`active`, `retired` or `legacy`). One agent may have several key ids during rotation.
  Secrets stay in the environment. A proxy host gets only its own key; only the verifier holds
  the full set, because HMAC keys can sign as well as verify.
- **One directory per key id:** `<root>/<key_id>/YYYY-MM-DD.jsonl`. The verifier uses only that
  directory's key. Rotation can then happen at any time of day. Existing files stay at the root
  and are always `legacy`. `log_files`, `prune_agent_logs`, the closed-file check in
  `_verified_fresh` and `.lock`/`.chain` handling must all learn this layout.
- **Trust depends on the key, never on the event's date:**

| Provenance | Permitted use |
|---|---|
| Active per-agent key, `actor.id` matches, `source.type = mcp_proxy` | Trusted session mapping |
| Legacy shared key, or no key (development) | Detection and historical evidence only. Never written to `agent_sessions`, and no backfill |
| `actor.id` does not match the key's agent | Integrity incident; that file is quarantined and contributes no mapping |
| Retired key | Lines inside the recorded boundary keep their trust. Anything past it is an integrity incident |

- **Retiring a key** writes a boundary that doesn't depend on the database:
  1. Stop its writers and verify its files to the end.
  2. Write `config/log_key_retirements/<key_id>.json`, listing each file's final line count and last
     chain link. It is version-controlled, like the blueprints.
  3. Mark the key `retired`. Config validation refuses a retired key without a boundary file.

  Under a retired key, extra lines, a different link or an unlisted file is an integrity incident and
  creates no mapping. Because the boundary is outside the database, a re-index, a rebuild or a restored
  backup reaches the same answer. The verifier keeps the key's secret until its last file and last
  mapping are gone. The shared legacy key is retired the same way.
- **Compromised key:** set the boundary at the last line still trusted, not the last line written.
  Mappings proven only by later lines are removed, and their cloud sessions are re-evaluated (D2).
- **Rollout order:** an agent may not have `cloud_principals` until it has an active per-agent key.
  Config validation enforces this. Otherwise its legacy-signed sessions would never map, and each
  would raise CLD-004.
- **One bad file must not stop the others.** Today any integrity error ends the whole run with zero
  events processed (probed). With per-agent files, one compromised proxy could blind detection for
  every agent. Quarantine the file, record the incident, and continue with the rest.
- **Integrity incidents must alert.** Today they only appear in the console, the exit code and the
  dashboard. Once the run continues past a bad file, that is too quiet: one agent could go unmonitored
  without anyone being told. Each new integrity incident queues one `high` alert, keyed by its ID, and
  the run still exits non-zero.
- **Who may emit:** only the proxy, from its launch configuration, never the model or the client.
- **Replay:** a copied line keeps its `event_id` and is dropped. A repeated `(agent_id, H)` is
  idempotent.
- **Conflict:** if two agents claim the same `H`, it becomes `ambiguous`, nothing is attributed
  through it, and an integrity incident is opened.
- **Residual trust:** the launcher sets both the proxy's `H` and the AWS `SourceIdentity`. TIP cannot
  detect a launcher that lies consistently in both. The agent must not hold a log key.

### D2 — Attribution state

**Pending state belongs to a cloud session, not a finding.** Most unmapped activity is ordinary
calls that trigger no rule, so there is no finding on which to record "pending".

```text
cloud_sessions(
  recipient_account_id, issuer_arn, session_instance,   -- PRIMARY KEY
  source_identity, session_name,                        -- '' when absent
  first_event_time, last_event_time, deadline,
  mapping_state, agent_id NULL)
```

**The session records who; each event decides whether it was allowed.** A binding can change while an AWS
session is open, so `binding_version` is not part of the session or its key. Every event is judged
against the binding in force at its own event time, as agent events already are, and the version used is
stored on the finding. `cloud_verified_events` stores `session_instance`, with an index, so a session's
events can be judged again when its mapping changes.

**What identifies a session.** Role, session name and even `SourceIdentity` can repeat, so
`session_instance` combines three values from `userIdentity`:

| Part | Source |
|---|---|
| Role and session name | `principalId` |
| Start time | `sessionContext.attributes.creationDate` |
| `H` | `sessionContext.sourceIdentity`, empty when absent |

An assumed-role event without `principalId` or `creationDate` has no cloud session: it is **unidentified**.

- **Not the access key.** G0 captured S3 calling KMS for a session: the `accessKeyId` was different, and all
  three values above were the same. Keying on it would split a session whenever an AWS service acts for it.
- **Chained roles:** each hop has its own role and start time, so each is its own row. `source_identity`
  ties the hops together.
- **Credential refresh** with the same `H` gives a new start time, so a new row that resolves to the same
  agent.
- **When in doubt, split rather than merge.** `creationDate` is precise to the second. Two sessions merge only
  if role, session name, `H` and second are all equal. With the same `H` they belong to the same agent. With no
  `H` they can't be told apart by launch anyway, and the role and name are the same for both. Rotating
  `TIP_EVIDENCE_KEY` no longer affects sessions.
- **Unidentified events** stay principal-scoped, are never merged into a session, and can't raise
  `unmapped_at_expiry`. CLD-001 to CLD-003 still apply to them. On an exclusive role with no
  SourceIdentity they still raise `missing_source_identity`, because ignoring them would leave a blind
  spot, but as one finding per role and UTC day however many events there are. Their number is a metric.
- Only assumed-role activity has a cloud session. Findings on IAM users, root and AWS services stay
  principal-scoped.
- G0 confirmed these AWS behaviours on real events.

**States and transitions**

`mapping_state` is `none` (no SourceIdentity), `pending`, `mapped`, `unmapped` or `ambiguous`. A finding's
`attribution_state` and `entity_id` follow from it and the binding at the event time:

| Mapping | Binding at the event time | Finding state | `entity_id` | CLD-004 reason |
|---|---|---|---|---|
| `mapped` | Valid, name accepted | `resolved` | Agent | None |
| `mapped` | None valid for this role | `boundary_violation` | Agent | `role_not_bound` |
| `mapped` | Valid, name mismatch on an `initial` role | `boundary_violation` | Agent | `session_name_mismatch` |
| `none` | Valid and exclusive | `boundary_violation` | Agent, through the binding | `missing_source_identity` |
| `none` | Anything else | `unresolved` | Principal | None |
| `pending` | Any | `pending` | Principal | None yet |
| `unmapped` | Valid and exclusive | `unresolved` | Principal | `unmapped_at_expiry` |
| `unmapped` | Anything else | `unresolved` | Principal | None |
| `ambiguous` | Any | `unresolved` | Principal | None; the integrity incident covers it |

- CLD-001 to CLD-003 give one finding per CloudTrail event, so no finding spans two binding versions.
- CLD-004 is its own finding: one per cloud session, reason and UTC day, not one per API call. All three
  are part of its `finding_id`.
- **A changed reason is a new finding, never an edit.** If a late mapping turns `unmapped_at_expiry` into
  `role_not_bound`, one transaction retracts the old finding, naming its replacement in
  `retraction_reason`, and creates the new one. A false-positive verdict on the old finding doesn't carry
  over, because the new one makes a different claim.
- `pending → mapped` when a trusted mapping arrives; `pending → unmapped` at the deadline.
- **The deadline runs from when TIP indexed the event**, not its event time, so catching up after an
  outage doesn't expire everything at once. It also requires a successful agent-indexing run after
  the deadline, so a stalled indexer can't create CLD-004s.
- **A late mapping** re-evaluates the session and its findings, and retracts the
  `unmapped_at_expiry` CLD-004. The row, its evidence and its alert history are kept.
- **One owner:** the attribution stage of `cloud_detection.run` is the only writer of attribution
  state and retractions. `correlation.run` only reads them. This changes the original plan, which
  gave re-resolution to correlation, and it is what makes shadow mode safe (D12).
- **Every run re-evaluates** all `pending` sessions, `unmapped` ones within the D8 horizon, and `mapped` or
  `ambiguous` ones whose mapping has changed, even when no new CloudTrail events arrived. When a new
  governance export changes a binding, the sessions of the affected roles and agents are judged again.
- **Each transition is one transaction:** the session state, the finding fields, any CLD-004
  raised or retracted, and the history rows. The update applies only if the state is still the one that
  was read, so repeating it changes nothing and writes no second history row.
- **When an attribution stops being valid:**

| Change | Session | Findings (other than CLD-004) | CLD-004s that relied on it |
|---|---|---|---|
| `mapped → ambiguous` | `agent_id` cleared | `unresolved`, `entity_id` back to the principal | Retracted |
| `mapped →` no mapping (removed, D1) | `agent_id` cleared, back to `pending` with a new deadline | `pending`, `entity_id` back to the principal | Retracted. `unmapped_at_expiry` may follow at the new deadline |
| `ambiguous → mapped` (conflicting claim removed) | `agent_id` set | Judged again from the table above | Raised if the table says so |
| Mapped session: binding no longer valid at the event time | Unchanged | `boundary_violation`, still the agent | `role_not_bound` raised |
| Mapped session: binding now valid at the event time | Unchanged | `resolved`, still the agent | `role_not_bound` retracted |
| Any other session: binding changed | Unchanged | Judged again from the table above | Raised or retracted as the table says |

  If a retracted CLD-004 becomes true again, its ID is the same, so the row is restored: `retracted_at` is
  cleared, `detected_at` is updated so the normal reopen rule applies, and history records both steps.

  In every case `principal_entity_id` stays the same, history records the old and new values, and alert
  history is kept. Cloud detection changes no incident. On its next run, correlation sees the difference
  and applies D4: it moves the finding back to a principal incident, or defers the move if the agent
  incident was triaged. It also recalculates the join level of findings that stay. Incident severity
  doesn't fall by itself (D7), so an incident that became `critical` through a join that is no longer
  valid stays `critical`, with a history row saying why, until an analyst lowers it.
- **Alerts don't wait for attribution.** A finding on a pending session is correlated under its
  principal straight away and moves later if it resolves (D4).
- History: `finding_history(finding_id, field, old, new, actor, reason, at)`. `actor` is a component
  (`cloud_detection`) or a user.

### D3 — Append, index and crash recovery

The log is the source of truth and the index is rebuilt from it.

1. Fetch and normalize a page. Drop events already indexed or in the log tail past the checkpoint.
2. Append the lines and fsync the data file, **then** write the chain links and fsync the chain file.
3. In one transaction: insert the index rows, the page's resume state and the file checkpoint.
4. Advance the evidence watermark after the last page of the window.

On restart, index any verified lines past the checkpoint before fetching again.

**Torn tail.** *Code today:* a half-written last line makes the file fail verification. The next
append is accepted on top of it, so the file never verifies again, and agent detection stops for
**all** files (probed). This is an existing bug, fixed in G1 in the shared `EventLog` writer.
- With data fsynced before links, a crash can leave data without a link, never a link without data.
  Bytes past the last valid link are therefore a crash remnant. Extra links still mean tampering.
- Under the file lock, before the next append, move the unlinked bytes to
  `<file>.torn-<timestamp>`, truncate to the last **chain-verified** line, and drop any partial
  link. The next indexing run finds the `.torn-` file and records it as a warning. A crash remnant is not
  an integrity incident and doesn't alert.
- **The writer never removes a linked line, and never needs the checkpoint.** Proxies have no database
  access, so only the verifier can compare a file with its checkpoint.
- **Verified lines end before the trusted checkpoint:** committed evidence has been lost, so this is not
  crash recovery. The verifier quarantines the file, raises an integrity incident and never lowers the
  checkpoint. An operator must resolve it. The writer can't notice this and will keep appending (probed:
  the append succeeds and the file's own chain verifies, but the checkpoint comparison catches it). Those
  later lines stay quarantined with the file until then.
- Do not cut back to the checkpoint itself: lines after it with a valid link are good evidence.
- Quarantined bytes are never evidence. Cloud events among them are fetched again, because the
  resume state had not advanced. Agent events cannot be fetched again, so the quarantine file is kept.

**Dedup key:** `PRIMARY KEY (recipient_account_id, event_id)`, from CloudTrail `recipientAccountId`
and `eventID`, both stored unchanged. Trail and region are not part of the key: the same event
delivered by two trails has one `eventID`. Records missing either field are rejected from production
evidence and counted; the normalizer's fallback hash ID remains for the ML path only.

**Expired continuation token:** restart the window from the last durable event time minus an overlap,
and rely on dedup.

### D4 — Incidents, moves and links

- A finding has exactly one owning incident, and an incident has exactly one primary entity.
- **A move is due when a finding's `entity_id` differs from its incident's** and the difference isn't
  already deferred. Correlation works this out on every run, so a repeated run does nothing.
- **Target:** if the finding's new entity has an eligible active incident (D10), attach the finding and
  keep that incident's ID. Otherwise create one. This works in both directions: to an agent, and back to a
  principal when attribution is lost.
- **ID of an incident created by a move:** `INC-` + sha256(`finding_id|entity_id|n`)[:10]. `n` is
  `move_count` on the finding's membership row, raised by one in the same transaction as the move and
  under the incident mutex, so A→B→A→B never reuses an ID and two runs can't use the same `n`. The existing
  formula hashes only `finding_id`, so moving the finding that opened the source incident would
  produce the source's own ID and collide. Incidents not created by a move keep the existing formula.
- **Partial moves:** findings move one at a time. An untriaged source is resolved with
  `re-attributed to INC-…` once it is empty, or `all findings retracted` once nothing else is left.
  Retracted findings never move.
- **Triaged source: the move is deferred.** The incident keeps the finding, and the finding's membership
  row records `deferred_entity_id`, `deferred_reason` and `deferred_at`, with one history row.
  - Later runs skip it while `deferred_entity_id` equals the finding's `entity_id`. If the attribution
    changes again, the deferral is updated once. If it returns to the incident's entity, it is cleared.
  - When an eligible incident for the new entity exists, now or later, it gets one `related_to` link.
  - A deferred finding counts towards severity only in the incident that owns it. It can't raise the
    linked incident to `critical`; that call stays with the analyst.
- **Invariant:** a finding that isn't retracted may differ from its incident's entity only while its move
  is deferred.
- **"Untriaged"** means `status='open'` with no history row by a human. The move checks this in the
  same transaction as the update, under the incident mutex.
- **Links:** `incident_links(from_id, to_id, kind, finding_id NOT NULL, reason, actor, at)` with
  `kind` in `re_attributed_to` or `related_to`, `UNIQUE(from_id, to_id, kind, finding_id)` and
  `CHECK(from_id <> to_id)`. `finding_id` is required because unique constraints treat NULLs as
  distinct. Links are history: code and UI read one hop and never walk the graph. A→B→A is therefore
  valid when an attribution is corrected twice, and a cycle cannot cause a loop.
- Links never copy, merge or delete alert rows.

### D5 — Indexing and detection progress

*Code today:* the index (`agent_verified_events`) and the detector marks (`agent_events_processed`)
are already separate. The danger is the **file checkpoint**: detectors read their events from the log
scan, which skips every line before the checkpoint. If indexing commits the checkpoint and a detector
then crashes, the retry sees zero new events and those detections are lost (probed: 2 events, then 0).

**Decision:** two transactions, each taking the detection mutex.
1. **Index:** verified events, `agent_sessions` and file checkpoints.
2. **Detect:** read work as "indexed but not processed" **from the database**, then commit findings,
   baselines and processed marks together, as today.

- A detector failure leaves its events unprocessed for the next run. Findings, baselines and marks
  commit together, so a retry cannot count anything twice.
- `--index-only` runs step 1 and never writes processed marks.
- Add `log_file` and `line_number` to `agent_verified_events`. Detection breaks timestamp ties by log
  order, which the table doesn't currently keep.
- **The migration writes no processed marks.** The current code commits index rows, checkpoints, findings,
  baselines and marks in one transaction, and a detector crash rolls all of them back (probed). An indexed
  event with a mark was therefore detected, and one without a mark never touched the baselines, so the
  next run can safely process it. The migration reports how many unmarked events it found; zero is
  expected.
- `agent_sessions.last_seen` is the latest `event_time` of any trusted event carrying that `H`.

### D6 — Bindings, SourceIdentity and CLD-004

**Binding fields (blueprint v2).** `exclusive` and `role_use` are required, with no default.
`cloud_principals` in a v1 file is an error; v1 files otherwise load as before and bind nothing.

```yaml
cloud_principals:
  - role_arn: arn:aws:iam::111122223333:role/agents/support-agent
    exclusive: true        # only this agent may use the role
    role_use: initial      # initial: assumed by the launcher | chained: assumed from another role
    valid_from: null       # optional; can only narrow the version's lifetime
    valid_until: null
```

**A binding is valid only when all of these hold at the event time:** its version is the one in force
(`version_at`), the delegation has not expired, the version is not revoked, approval is present, and
the time is inside `valid_from`/`valid_until`. A future `valid_until` never extends an expired or
revoked version. `approved_tools` still governs MCP tools only and grants no cloud permission.

**Session name.** The launcher sets `SourceIdentity = RoleSessionName = H` for the first role. In a
chained session, AWS keeps `SourceIdentity`, but the caller picks a new session name. So the name must
equal `H` for `initial` roles and is recorded but not judged for `chained` ones. Declare a role used
both ways as `chained`.

| CLD-004 reason | Applies when | Exclusive roles only? |
|---|---|---|
| `missing_source_identity` | Bound role, no SourceIdentity; immediate | Yes. A shared role stays principal-scoped, with no agent attribution |
| `unmapped_at_expiry` | Bound role, SourceIdentity still unmapped at the deadline | Yes. A human's SourceIdentity on a shared role is normal |
| `session_name_mismatch` | `H` maps to the bound agent, `initial` role, name is not `H` | No |
| `role_not_bound` | `H` maps to an agent with no valid binding for this role | No |

An unbound role with an unmapped SourceIdentity is unresolved and raises nothing.

**Lifecycle of `H`**

| Event | `H` | AWS session |
|---|---|---|
| Agent launch | The launcher generates a new UUID4 | New `AssumeRole` with `H` |
| Each of the agent's proxies starts | Same `H`, passed by the launcher as `TIP_HOST_SESSION`. Each proxy emits its own session-start | Unchanged |
| One proxy restarts during the launch | Same `H`, another session-start, same mapping | Unchanged |
| Credentials refreshed | Same `H` | New start time, so a new cloud session |
| Agent process relaunched | New `H`; all proxies restart | New `AssumeRole` |

A proxy belongs to one launch, in HTTP mode too. It takes one `H` at startup and stamps every client
session with it, so a long-lived HTTP proxy shared between launches would give them all the same `H`.
Such a proxy must run without `H`; it then creates no mapping and supports only Level 2.

The launcher and proxy CLI check `H` against
`[\w+=,.@-]{2,64}`; `validate_agent_event` checks it only on session-start events, so older logs stay
readable. SourceIdentity is an attribution signal, never authorization. Governance
decides which bindings exist; TIP only judges whether the observed evidence satisfies them. The deployer guide covers the
trust-policy conditions and permissions for both initial and chained roles.

### D7 — Severity and alerts

**One stored scale: `low`, `medium`, `high`, `critical`**, shown as Low, Moderate, High, Critical.
These are the values already in the database plus one, so stored severities, `alerted_severity` and
outbox keys need no conversion. A second `alerted_canonical_severity` column would hold the same value
and could drift, so it is not added.

- One ordering, `RANK`, gains `critical: 4`. `mark_alerted` uses it instead of its hard-coded
  high-over-medium check, and `ALERT_TIER` gains Critical.
- Keys stay `INC-…[-generation]-<token>`. An incident alerted at `high` that becomes `critical` queues
  exactly one new alert, with key `INC-…-critical`.

| Detector | Severity |
|---|---|
| AGT rules | As emitted today |
| CLD-001 high resource count | medium |
| CLD-002 IAM change by a governance-bound agent role, or in an agent's proven session on any role | high |
| CLD-002 IAM change by an AWS service or service-linked role | medium until its firing rate is measured |
| CLD-003 admin-scope IAM change | high |
| CLD-004, any reason except `unmapped_at_expiry` | high |
| CLD-004 `unmapped_at_expiry` | medium |

1. Base severity is the highest among the incident's findings that aren't retracted.
2. `critical` only when a high AGT and a high CLD-001 to CLD-003 finding share a proven session. Every other
   combination stays at the base. No detector emits `critical`. **Changed 2026-12-28:** this first required
   Level 1, so an attack through an unapproved role, the worst case, could never be `critical`.
3. Severity never falls automatically while an incident is active. Only an analyst can lower it, with a
   recorded reason.
4. A move alerts only if it raises the target's severity, and that alert names the source incident.

### D8 — Retention

*Code today:* each daily file has its own chain, so deleting one doesn't break the others. But a
pruned file can't be told apart from one an attacker deleted.

- **Recoverable deletion:** write a `log_retention_manifest` row as `pending` (file, line count, last
  link, reason), unlink the file and its sidecars, then mark it `complete`. On startup, finish any
  `pending` rows. Unlinking a missing file is not an error.
- **What counts as missing:** a file with a checkpoint but no manifest row. Days without traffic never
  had a file and are not flagged. Prune a checkpoint only once its manifest row is `complete`. A file
  deleted before it was ever indexed can't be detected; the threat model says so.
- **The file is the unit of retention.** If an active incident references any event in a file, keep the
  file **and** the index rows and processed marks for all its events. Marks are pruned by age today;
  dropping them while the log or index rows remain would make old events look new and detect them again.
- **Late-mapping horizon:** `history_days` (365 by default). A cloud session that is still `unmapped`
  then becomes final and is no longer re-evaluated.
- **Each mapping carries its own proof.** `agent_sessions` stores the exact log line of its first trusted
  event, the chain links before and after it, the key id, file and line number. That is enough to
  re-check which key signed it after the log file is pruned (probed: it holds without the file, and
  fails for another key or an edited line), at about 1 KB per session. Log files therefore don't have to
  be kept for as long as mappings.
- **What lives how long:**

| Row | Kept until |
|---|---|
| `cloud_sessions` | The horizon has passed **and** no retained finding or active incident refers to it |
| `agent_sessions` | `last_seen` plus the horizon has passed **and** no retained `cloud_sessions` row has its `H`. Both sides of an ambiguous `H` are kept together |

- **Rebuild and restore:** mappings whose logs still exist can be rebuilt from them. Older ones come only
  from a database backup, so the backup must cover `agent_sessions`. After restoring one, files pruned
  since the backup are reported as missing, and an operator acknowledges them. TIP doesn't assume they
  were pruned legitimately.

### D9 — Evidence sources and protection

| Class | Destination |
|---|---|
| `cloudtrail_cwl` (management events via CloudWatch Logs) | Production cloud evidence |
| `cloudtrail_cwl_data` (data events) | Production cloud evidence, when configured |
| `csv_import`, `s3_export` | Never the evidence log |
| `mock`, `fixture`, `local` | Never a production store |

Records carry `source_class` and `provenance`. Access-key IDs are stored only as `evidence_digest`
(HMAC under `TIP_EVIDENCE_KEY`, with its key id) and are removed from every stored field, log line and
error message. Production already refuses to start without that key.

### D10 — Correlation levels

All windows use **event time**. Reopen uses `detected_at`.

An agent finding's sessions are the trusted `host_session` values of its evidence events. They are saved
in `attributes` when the finding is written, because the stored evidence list is capped
(`MAX_EVIDENCE`). AGT-002, AGT-006 and AGT-008 are always treated as having none.

To join a cloud finding to an incident, both must have the same agent `entity_id` and be within
`window_minutes` (default 60), counting the finding's whole duration. **Changed 2026-12-28:** two findings that
make an incident `critical` (D7) join whatever the time between them, or an attacker only has to wait. The first
matching row then decides. An incident's sessions are all the
known sessions of its findings.

| # | Situation | Result |
|---|---|---|
| 1 | Both sides have known sessions and the cloud `H` is not among the incident's | **Never join.** No exceptions, boundary violations included |
| 2 | Same session, finding state `resolved` | Level 1 |
| 3 | Same session, finding state `boundary_violation` | Level 2, rationale `boundary_violation` |
| 4 | The incident has no known session, or the cloud finding has no SourceIdentity and was attributed through an exclusive binding | Level 2 |

- **A mapped `H` with an invalid role binding is enough for Level 2, never Level 1.** The mapping says who
  acted; the binding says whether they were allowed to. The finding keeps its `boundary_violation` state
  and reason everywhere it appears, so it can't pass for approved activity.
- `pending` and `unresolved` findings have a principal as `entity_id`, so they never join an agent's
  incident. They group with other findings of the same principal within the same window.
- A cloud finding prefers a Level 1 incident, then Level 2, then opens its own if medium or higher.
  Agent-to-agent grouping is unchanged.
- The cloud finding's membership row stores `level`, `rationale`, `matched_finding_id`, `host_session`
  and `binding_version`.

**Two settings, provisional from G0 and then checked against production:**
- `pending_deadline` ≥ 2 × agent-indexing interval + longest run + scheduler delay.
- `correlation_lookback` ≥ delivery-delay allowance + cloud-ingestion interval + agent-indexing interval +
  longest run + scheduler delay.

The allowance is the upper 95% confidence bound of p99. That needs at least 300 independent samples; with
fewer, no p99 is published, the longest delay seen is used, and the setting is marked provisional. Both
settings live in `config/`, so changing them needs no migration. TIP records the delay of every event it indexes, so both settings are reviewed against
real traffic. A delay above the allowance is reported.

The scheduler runs the pipeline and then agent detection every 6 hours by default, so expect values
above 12 hours unless that interval is shortened.

### D11 — Entity IDs

| Principal | Entity ID |
|---|---|
| Agent | `agent:<agent_id>` |
| Role (including assumed-role sessions) | `aws-role:<issuer role ARN>`, path included, never the session ARN |
| IAM user | `aws-user:<user ARN>` |
| Root | `aws-root:<partition>:<account>` |
| AWS service | `aws-service:<invokedBy>` |
| Anything else | `aws-other:<type>:<account or ->:<principalId or ->` |

**The two entity fields on a finding:**

| Field | Meaning | Changes? |
|---|---|---|
| `principal_entity_id` | The AWS principal CloudTrail observed. Always set on cloud findings, empty on agent findings | Never |
| `entity_id` | Who the activity is attributed to: the agent when attributed, otherwise the same value as `principal_entity_id` | Only through a D2 transition |

Correlation groups by `entity_id` only. **Attribution is not authorization:** `entity_id = agent:…` says who
acted, including for a `boundary_violation`. Anything that needs to know whether the activity was allowed
must read `attribution_state`.

Bindings compare the full role ARN. (Role names should already be unique within an account
regardless of path, which G0 checks. The issuer ARN includes the path either way.)

### D12 — Storage, shadow mode and ownership

- **One persistence module for incidents,** used by both owners. The setting changes who correlates,
  not where the data lives.
- **No compatibility views.** Every reader and writer of `agent_incidents` is in this repo
  (`detection/`, `dashboard/`, `scripts/prune.py`), so G5b renames the tables and updates them all
  together. Read-only views would break rollback, and `prune.py` would silently skip them on SQLite.
- **Owner setting lives in the database,** not an environment variable: two hosts could hold different
  values. `correlate` reads it in the same transaction that takes the incident mutex, so one owner
  acts at a time.
- **The mutex covers the whole step:** owner check, incident changes, outbox insert and
  `alerted_severity`, in one transaction. Today `_alert` queues on separate connections after
  `correlate` commits, so ownership could change in between. `enqueue_alert` must accept the open
  connection. Webhook delivery stays outside the transaction; outbox claims already make it safe.
- **Shadow mode** writes only `shadow_incidents`, `shadow_incident_findings`,
  `shadow_incident_history`, `shadow_incident_links` and `shadow_alert_keys` (the alerts it would have
  sent). It never writes production incidents, findings or the outbox.
- **Consistent input:** correlation loads findings with a single `SELECT`, which is one consistent
  snapshot on both databases. Each run records a digest of that input. The same input from the same
  starting state must give the same result. A watermark isn't enough, because findings change in place
  when attribution changes.
- **Rollback to `detection`** uses the same tables, correlates agent findings only, and leaves incidents
  holding cloud findings untouched until the switch back. Rolling back to pre-migration *code* needs the
  database backup taken in G5b.
- **Migrations own all DDL.** Remove `CREATE TABLE IF NOT EXISTS` from the six modules that run it now:
  `detection/store.py`, `detection/incidents.py`, `decision/triage_store.py`,
  `reporting/alert_outbox.py`, `reporting/history_store.py` and `reporting/narrative_log.py`. An empty
  database is created at head automatically, so the demo and tests still just work. An existing database
  behind head refuses writes and names the migrate command.
- **Code older than the database refuses to write too.** Without this, a process still running the old
  version after the G5b rename recreates the old tables empty, then reopens and re-alerts incidents that
  were already closed (probed with a false positive). The check runs on every write connection and must
  ship in G1, so every process running at cutover already has it.

### Smaller decisions

- **Hash fields:** the original-field list goes in `docs/contracts.md`, serialized as `_hash_events`
  does today.
- **Parquet check:** compare schema, row order and values with `assert_frame_equal`, plus bytes under
  the pinned library versions.
- **CLD-002 condition:** an IAM write (exact `eventName` list in the contracts) by a role bound to an
  agent, any role in a session proven to be an agent's, an AWS service or a service-linked role. The old `service` label is unusable here: it covers
  every assumed role, including people signed in through SSO.

---

## Part 2: Gated implementation plan

Each milestone ends in a **gate** that must pass before dependent work starts. "CI green" means the
existing suite plus `python -m scenarios.evaluate --check`, on SQLite **and** Postgres. Acceptance test
numbers are those in section 15 of the original plan.

### G0 — Go/no-go on AWS assumptions (external)

**Status: closed on 2026-12-24** after two captures ([results](g0-results.md)). The no-go path isn't needed.
Accepted without a p99 for delivery delay, which would need about 50 hours of sampling: the delivery-delay
allowance is provisionally 317 seconds, the longest seen in 10 samples per main event class. Review it against
the delays TIP records from G2 on, and before running detection every few minutes. G0 also changed D2:
`accessKeyId` varies within a session, so it is no longer part of `session_instance`.

**Work**
- Capture real CloudTrail through CloudWatch Logs: `AssumeRole` with `SourceIdentity`, a chained
  `AssumeRole` with a different session name, activity in both sessions, one management event and one S3
  data event. Commit redacted fixtures under `tests/fixtures/cloudtrail/`.
- Test trust-policy behaviour with real calls, both allowed and denied, for initial and chained roles:
  no `SourceIdentity`, a wrong one, and an attempt to change it while chaining.
- Capture two sessions of one role with the **same** session name, a credential refresh, a console
  session, and a session making calls through another AWS service.
- Include a role with an IAM path, and try to create a second role with the same name under another path.
- Measure delivery delay per event class: at least 500 events each, over several days and times of day.
  Events from one burst count as one sample when judging confidence.

**Gate**
- [x] Issuer ARN, session name, `sourceIdentity`, `recipientAccountId` and `eventID` are confirmed, or
      marked unsupported, for each event class.
- [x] Chaining keeps `sourceIdentity`, and the session name is shown to change.
- [x] Each trust-policy case has a recorded result, including the denials.
- [x] The issuer ARN matches the binding's `role_arn` exactly, path included, and identifies one role.
- [x] Every claim rests on a captured event or call result. Documentation alone doesn't pass.
- [x] `accessKeyId`, `principalId` and `creationDate` availability is recorded per event class, and
      `session_instance` tells apart two sessions with the same name (D2).
- [x] p50/p95/p99 delay recorded per class with sample count and confidence range. Both D10 settings are
      marked provisional. *Accepted with p50, p95 and the longest delay; too few samples for a p99.*
- **No-go path:** where `sourceIdentity` is unavailable, drop the SourceIdentity work from **G3**, all
  four CLD-004 reasons, Level 1 joins and the `critical` escalation. What remains is CLD-001 to 003,
  with Level 2 attribution for exclusive roles through their binding. If only one event class lacks it,
  apply this to that class alone.

### G1 — Contracts, migrations and existing bugs

**Status:** built, and every gate item is met locally on SQLite and PostgreSQL. CI has not run on it yet.

**Work**
1. `docs/contracts.md`: D1–D12 written as contracts, including the key-retirement boundary format. The
   session-identity contract is marked provisional until G0 confirms its fields.
2. Fix `Observer.http_session()` to pass `host_session`.
3. Fix torn-tail recovery in `EventLog` (D3), and quarantine a bad file instead of stopping the run
   (D1).
4. Fix retention: file-level rule, processed marks and recoverable manifest (D8).
5. Session-name validation at the proxy CLI (D6).
6. Migration framework on both databases, owning all DDL (D12).
7. Severity ordering: add `critical` to `RANK` and `ALERT_TIER`, and make `mark_alerted` compare by rank
   (D7). Nothing emits `critical` yet.
8. Acceptance tests from the contracts: one behaviour each, `xfail(strict=True, reason="G<n>")`.
9. Threat model (D1 residual trust, D8 limits), deployer guide and roadmap placement.

**Gate**
- [ ] CI green, including a Streamable HTTP test that keeps `host_session`. Acceptance test 13 passes.
- [ ] Kill the writer mid-line, between data and links, and mid-link: the file verifies after the next
      append, no linked line is lost, and the remnant is quarantined with a warning, not an alert. Extra links are still reported as
      tampering.
- [ ] A file whose verified lines end before its checkpoint is quarantined, its checkpoint is unchanged, and
      later appends don't clear the incident.
- [ ] Each new integrity incident queues exactly one alert, and the run exits non-zero.
- [ ] Valid lines after the checkpoint are kept and indexed when a torn tail is removed.
- [ ] `mark_alerted` is tested for every pair of severities: it moves up, never down. Keys for existing
      severities are unchanged, and high → critical gives one new key.
- [ ] One damaged file raises an integrity incident while events in other files are still detected.
- [ ] Killing the prune at each step then restarting completes it. Deleting a checkpointed file by hand
      raises an integrity incident; an idle day doesn't.
- [ ] After pruning around an active incident, a `full_verify` run finds zero new events.
- [ ] A database from `a6b948e` migrates to head on both backends. Re-running is a no-op, and a migration
      killed partway restarts to head.
- [ ] An old database containing an indexed but unmarked event keeps it unmarked, and the next run detects it
      once, with the same baselines as a run that never failed. Marked events are not detected again.
- [ ] Code refuses to write to a database that is behind **or ahead of** its own version.
- [ ] No `CREATE TABLE` remains outside migrations.

### G2 — Cloud normalization and durable evidence

**Status:** built, and every gate item is met locally on SQLite and PostgreSQL. CI has not run on it yet.
The "real batch" is the redacted G0 captures. Choices made while building:
- The models still train on the batch in memory. The same pages are stored as evidence as they arrive.
- Each side has its own mark, and a fetch starts from the older one. No page token is stored: an
  interrupted fetch starts its window again, and events already stored are skipped.
- A damaged file for the current day stops storage until someone deals with it. Its events are fetched
  again later, while CloudWatch still has them. A damaged older file is reported, and storage continues.

**Work**
- Add `event_time_utc`, `recipient_account_id`, `principal` (issuer ARN, session name, source identity,
  session instance, entity ID) and `resources`. Keep `timestamp` and `action` unchanged.
- Keep `input_events_sha256` over the original fields; add `input_events_sha256_v2` over all.
- Cloud evidence log with its own key id, using the shared writer, and
  `cloud_verified_events(..., PRIMARY KEY (recipient_account_id, event_id))`, indexed by session, with its
  retention rule.
- The D3 append, resume and reconcile protocol. Source classes and access-key digests (D9).
- Separate ML mark. Mock and local runs keep the in-memory path.

**Gate**
- [ ] On existing fixtures: features, metrics, legacy hash and `timestamp` strings are identical
      (acceptance 21).
- [ ] One stored real batch gives identical features through the old and evidence-log paths.
- [ ] Kills mid-page, after append and before index commit lose nothing and duplicate nothing
      (acceptance 18). An expired token resumes without loss.
- [ ] The same event from two trails gives one line. The same `eventID` in two accounts gives two.
- [ ] An ML failure and re-run appends nothing (acceptance 17).
- [ ] With `APP_ENV=production`, mock, CSV and S3 records are refused (acceptance 16).
- [ ] No raw access-key ID appears in the log, database or output.
- [ ] The G0 captures of two same-named sessions get different `session_instance` values. Events without
      `principalId` or `creationDate` get none.

### G3 — Governance bindings and sessions

**Status:** built, and its gate items are met locally. CI has not run on it yet. The user chose to go ahead
without the second entry condition below. Blueprint v2 was built as D6 describes it and is **provisional**: if
the agreed format differs, only the loader in `detection/blueprints.py` changes. **The gate stays open** until
a file from the real exporter loads. The demo still signs with one shared key.

**Entry conditions** for the binding and SourceIdentity work:
- G0 has passed, or its no-go path has been applied.
- GenAI IAM Governance has agreed the v2 contract, and a file from its **real exporter** loads. A
  hand-written example doesn't count.

Until then, only per-agent keys, session-start events and the indexing split may proceed.

**Work**
- Blueprint v2 and the resolver (D6). The matching export in GenAI IAM Governance is an external
  dependency.
- Per-agent keys and directories, and the key-retirement command (D1).
- `agent.session.started`, emitted once per proxy start and ignored by every detector.
- `agent_sessions` with `UNIQUE(agent_id, host_session)`, an index on `host_session`, trusted sources only,
  and the stored proof and retention rule (D8).
- Split indexing from detection, and add `--index-only` (D5).
- Update the demo and `scenarios/real_agent.py`.

**Gate**
- [ ] Scenario and real-agent results are unchanged.
- [ ] A session with no tool calls is mapped (acceptance 9).
- [ ] A legacy-key event is still detected on but creates no mapping. Agent A's key claiming agent B is
      quarantined.
- [ ] Under a retired key, an added line, a changed link and an unlisted file each raise an integrity
      incident. Rebuilding from an empty database and restoring an old backup give the same trusted
      mappings as before.
- [ ] Moving a boundary back after a compromise removes exactly the mappings proven past it.
- [ ] Two proxies share `H`; one restarts while the other keeps emitting; then the agent relaunches with a new
      `H`. The registry has exactly two sessions, every event belongs to the right one, and session-start
      events never count as executions. Late events may make the two time ranges overlap.
- [ ] A proxy without `H` creates no mapping.
- [ ] A mapping's proof verifies after its log file is pruned. Pruning never removes a mapping whose `H` is
      still used by a retained cloud session.
- [ ] Two agents run at once under different keys with no lost events, and a mid-day rotation loses none.
- [ ] **Detector crash then retry gives the same findings and baselines as a run that never crashed.**
- [ ] `--index-only` followed by a normal run gives the same result too, and writes no processed marks.
- [ ] Resolver tests cover unbound, expired delegation, revoked, superseded version, narrowed window,
      ambiguous, and a future `valid_until` on a revoked version.
- [ ] Missing `exclusive` or `role_use`, `cloud_principals` in v1, or a bound agent without its own key
      is refused. (Since 2026-12-28 the key is only required by `decision.config_validation`. At run time a missing
      key is reported and no longer stops the others.)

### G4 — Canonical findings, attribution and cloud detection

**Status:** built, and tested locally on SQLite and PostgreSQL. CI has not run on it yet. **One gate item is
open:** CLD-001 and CLD-002 firing rates need real traffic, so the CLD-001 limit of 25 is provisional. Choices
made while building:
- CLD-001 to CLD-003 ignore refused calls.
- Events without a session are judged when they arrive, and not again if a binding changes later.
- Agent findings from before the migration have no known sessions, so they can only join at Level 2.

**Work**
- `findings`: `finding_id` (unchanged for agent findings), `domain`, `detector_id`, `entity_id`,
  `principal_entity_id`, `event_time`, `last_event_time`, `detected_at`, `severity`, `confidence`,
  `attribution_state`, `attribution_reason`, `retracted_at`, `retraction_reason`, `attributes`,
  `evidence_refs`, `provenance`. Agent findings are written here in the same transaction as
  `agent_findings`.
- `finding_history` and `cloud_sessions` (D2).
- `cloud_detection.run`: the attribution stage, then CLD-001 to CLD-004, with one progress mark. Rules
  read raw CloudTrail fields only.
- Cloud scenarios in `scenarios.evaluate --check`.
- Metrics: pending sessions, oldest pending age and ambiguous mappings.

**Gate**
- [ ] A retracted CLD-004 that becomes true again is restored under the same ID, not duplicated.
- [ ] Every row of both D2 tables has a test covering the session, findings, CLD-004s and history.
- [ ] Every CLD rule and CLD-004 reason has positive and negative fixtures, including shared roles and
      chained roles with a different session name.
- [ ] Acceptance 4–8 and 14 pass, with 6 limited to exclusive roles.
- [ ] Two sessions of one role with the same session name, started at different seconds, never share a row, a
      CLD-004 or a retraction.
- [ ] Calls an AWS service makes for a session, with a different access key, stay in that session's row.
- [ ] A late mapping that shows an unbound role retracts `unmapped_at_expiry` and creates `role_not_bound`
      with a new ID, in one transaction.
- [ ] `principal_entity_id` never changes across any transition.
- [ ] A session past the horizon is final and is not re-evaluated.
- [ ] A late mapping retracts the expiry CLD-004 with a history row naming the actor. A second run changes
      nothing.
- [ ] A session mapping that arrives with **no new CloudTrail events** still resolves the pending session.
- [ ] A kill at any point in a transition leaves either the old state or the complete new one.
- [ ] A binding that changes mid-session leaves one session row. Events on each side of the change are judged
      by their own version, and nothing is raised twice.
- [ ] 1,000 unidentified events on one exclusive role in a day give one CLD-004, and none give
      `unmapped_at_expiry`.
- [ ] A stalled agent indexer raises no `unmapped_at_expiry`.
- [ ] CLD-001 and CLD-002 firing rates on real events are recorded, and the CLD-001 threshold is set from
      them.
- [ ] `findings` matches `agent_findings` one to one.

### G5a — Correlation in shadow mode

**Status:** built, and every gate item is met locally on SQLite and PostgreSQL. CI has not run on it yet.
There is one engine (`correlation/engine.py`) for both owners and for the rehearsal. Incidents, membership,
history and alert keys were identical to the previous code on three simulated weeks. The only difference is that
findings starting at the same instant now have a fixed order.

**Work**
- `correlation.run` with the D10 joins, D4 moves and links, and D7 severity, through the shared
  persistence module, writing shadow tables only.

**Gate**
- [ ] **Immutability:** with nothing else running, every production table is identical before and after a
      shadow run that includes moves and already-applied late mappings, on both databases. This names
      `alerted_severity`, incident generations, outbox rows, finding attribution and processed marks.
- [ ] Correlation, shadow or not, never writes `findings`, `finding_history` or `cloud_sessions`.
- [ ] **Consistency, tested separately:** while detection commits transitions during the run, correlation
      sees each one entirely or not at all. Replaying its recorded input from the same starting state
      gives identical output.
- [ ] An A→B→A→B re-attribution gives distinct incident IDs, displays correctly, and correlation finishes
      normally.
- [ ] On the agent-only corpus, shadow incidents and alert keys match production: IDs, membership,
      severity and status.
- [ ] Acceptance 1–3, 10–12, 15 and 20 pass. Concurrency tests run on both databases.
- [ ] Moving the finding that opened the source incident creates a different ID. With an active target,
      the target's ID is kept.
- [ ] One of three findings moves and two stay.
- [ ] A triaged source defers the move: after ten runs there is one deferral, one history row and one link.
      The link also appears when the agent incident opens later. A second attribution change updates the
      deferral once, and returning to the original entity clears it.
- [ ] The D4 invariant holds after every correlation test.
- [ ] Each D10 row has a test, including a boundary violation from a different session (no join) and a
      mapped `H` with an invalid binding (Level 2).
- [ ] Every D7 rule has a test, including high → critical giving exactly one new alert key.
- [ ] A finding that loses its attribution moves back to a principal incident, or is deferred if the agent
      incident was triaged. Its earlier alerts are still there.
- [ ] Two parallel runs give the same state as one. When both try to move the same finding, there is one
      move, one new incident ID and `move_count` rises by one.

### G5b — Cutover

**Status:** the tables are unified and the owner switch works, tested locally on SQLite and PostgreSQL. CI has
not run on it yet. **One gate item is partly open:** the only real database available holds no agent incidents,
so "no duplicate alerts" is shown on synthetic data. The owner stays `detection` until an operator switches it.

**Work**
- Stop all TIP processes, back up the database, then rename to unified incident tables, keeping IDs,
  history, generations and `alerted_severity`. Update every reader and writer in the same change.
- Database-held owner setting (D12). `detection.run` and `correlation.run` both check it. The scheduler
  runs correlation after both detection jobs.
- `alert_brief` covers cloud findings. Cloud run-level triage is unchanged.

**Gate**
- [ ] The first run after migration queues zero duplicate alerts, on synthetic data and a copy of a real
      database (acceptance 19).
- [ ] Switching to `detection` and back **after** the migration works, with no duplicate or missing alerts.
- [ ] Both owners running at once: only the configured one writes or alerts.
- [ ] Killing the run after the incident change, after the outbox insert, and just before commit leaves
      nothing behind. The next run produces the change and exactly one alert.
- [ ] Run A holds the mutex, an administrator requests an owner switch, and A commits its incident and
      outbox changes. Only then does the switch apply, and run B sees the new owner.
- [ ] Migration and rollback are tested with G1-or-later processes still running: they are refused,
      recreate no tables and send no alerts.
- [ ] Restoring the backup with the previous code version works.
- [ ] No `xfail` markers remain.

### G6 — API and dashboard

**Work**
- Incident, finding, entity and evidence endpoints under `tip:read`, `tip:export` and `tip:triage`, with
  dashboard roles mapped in `config/roles.yaml`.
- Show primary entity, principal, correlation level and rationale, both severities, attribution state,
  retractions, move history and deferred moves.

**Gate**
- [x] Every endpoint is tested with each scope. Read and export tokens get 403 on every mutation.
- [x] A browser walkthrough follows one cross-domain incident from alert to evidence.

**Done 2026-12-29.** `tests/acceptance/test_api.py` fails when a route is added without a scope. The
walkthrough used made-up data and read the alert from the outbox, because no webhook was set up. Added while
building: a shared `API_KEY` can't triage, since the history has to name a person.

### Later

CLD-005; soak tests against live AWS; an import store for CSV and S3 data; baseline rollback.

---

## Dependencies

```text
G0 ─────────────┐
G1 ─┬─> G2 ─────┼─> G4 ─> G5a ─> G5b ─> G6
    └─> G3 ─────┘
```

G0 and G1 can start now. G2 and G3 can run in parallel after G1. G2's session identity waits on
the G0 captures. G3's binding and SourceIdentity work
waits on G0 and the governance export, and G4's attribution work waits on both.
