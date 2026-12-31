# Contracts: linking agent sessions to cloud activity

The rules the code follows. Everything here is implemented and tested. **Provisional** marks a value still to be
checked against real traffic. `H` is a host session: one ID per agent launch.

## 1. Trusted sources

- One key ID belongs to one agent, listed in `config/log_keys.yaml`. Files live in `<root>/<key_id>/YYYY-MM-DD.jsonl`; files at the root
  are always `legacy`.
- Only `source.type = mcp_proxy`, signed by an `active` key whose agent equals `actor.id`, may create a
  session mapping. Legacy and unkeyed logs are used for detection only.
- A file that fails verification contributes nothing. Other files are still processed. The run exits
  non-zero, and each integrity incident queues one `high` alert, key `INTEGRITY-<first 16 of its ID>`.

**Key retirement.** `config/log_key_retirements/<key_id>.json`, committed before the key is marked
`retired`:

```json
{
  "schema_version": 1,
  "key_id": "support-2026a",
  "agent_id": "support-agent-01",
  "retired_at": "2026-12-20T00:00:00Z",
  "reason": "rotation",
  "files": [{"name": "2026-12-19.jsonl", "line_count": 412, "last_link": "<64 hex>"}]
}
```

Under a retired key, a line past the boundary, a different link at the boundary, or a file not listed is
an integrity incident and creates no mapping. After a compromise, the boundary is the last line still
trusted, not the last one written.

## 2. Cloud session identity

The CloudTrail fields it relies on were [confirmed on real AWS](aws-test-results.md).

- Key: `(recipient_account_id, issuer_arn, session_instance)`.
- `session_instance` is `principalId`, `creationDate` and `sourceIdentity` (empty when absent) together. Never
  the access key, which differs when an AWS service acts for the session. Without `principalId` or
  `creationDate`, the event is unidentified: it gets no session and can't
  raise `unmapped_at_expiry`.
- `mapping_state`: `none`, `pending`, `mapped`, `unmapped`, `ambiguous`. Two agents claiming one `H` is
  `ambiguous` and maps to neither.
- Every event is judged against the binding in force at its own event time.
- The mapping says who acted; the binding says whether they were allowed to:

| Mapping | Binding at the event time | Attribution | Entity | CLD-004 reason |
|---|---|---|---|---|
| `mapped` | Valid, name accepted | `resolved` | Agent | None |
| `mapped` | None valid for this role | `boundary_violation` | Agent | `role_not_bound` |
| `mapped` | Valid, wrong name on an `initial` role | `boundary_violation` | Agent | `session_name_mismatch` |
| `none` | Valid and exclusive | `boundary_violation` | Agent, through the binding | `missing_source_identity` |
| `pending` | Any | `pending` | Principal | None yet |
| `unmapped` | Valid and exclusive | `unresolved` | Principal | `unmapped_at_expiry` |
| Anything else | | `unresolved` | Principal | None |

- When a mapping or binding changes, the session is judged again. A CLD-004 that no longer holds is retracted, and
  restored under the same ID if it becomes true again. A changed reason is a new finding.
- `cloud_detection.run` is the only writer of attribution and retractions. Each transition is one
  transaction and does nothing when repeated.
- A session waits `pending_deadline_hours` (`config/cloud_detection.yaml`) for its agent. It becomes
  `unmapped` only if agent logs were also read without any integrity problem after that deadline.
- Sessions whose last event is older than `history_days` are final.
- Events without a session are judged when they arrive, and not again if a binding changes later.

## 3. Append, recovery and dedup

- Data is fsynced before its links. Bytes past the last linked line are a crash remnant, moved to
  `<file>.torn-<time>` before the next append or detection run and reported as a warning.
- A linked line is never removed. Extra links, an edited line or a missing chain is tampering.
- Verified history that ends before, or differs from, the trusted checkpoint is an integrity incident. The
  checkpoint is never lowered.
- Cloud events dedupe on `(recipient_account_id, event_id)`, unchanged from CloudTrail. A record missing
  either is rejected and counted.

## 4. Incidents, moves and links

Applies once `correlation` owns incidents (section 12).

- One finding, one owning incident; one incident, one primary entity.
- A move goes to an eligible active incident of the new entity, otherwise to a new one with ID
  `INC-` + sha256(`finding_id|entity_id|move_count`)[:10].
- Only an untriaged source (`open`, no history row by a person) gives up a finding. Emptied, it is resolved
  with `re-attributed to INC-…`. A triaged source keeps the finding, and the move is deferred and linked.
- An incident created by a move starts with its source's `alerted_severity`, so only a higher severity alerts.
- Findings that start at the same instant are handled in order of finding ID.

## 5. Indexing and detection

- Indexing commits first, in its own transaction. Detection then reads events that are indexed but have no
  processed mark, and commits the marks together with findings and baselines.
- `--index-only` stops after the first step and writes no marks.

## 6. Bindings and CLD-004

**Blueprint v2 is provisional** until GenAI IAM Governance agrees it and a file from its real
exporter loads.

- `H` matches `[\w+=,.@-]{2,64}` (ASCII), checked by the launcher and by the proxy at startup.
- Blueprint v2 `cloud_principals` entries need `role_arn`, `exclusive` and `role_use`
  (`initial` or `chained`), and the version needs `approval`. `valid_from` and `valid_until` can only shorten
  the version's lifetime.
- A bound agent needs its own active key. `python -m decision.config_validation` refuses one without. A running
  system carries on: other agents are judged as usual, `cloud_detection.run` names the agent and exits non-zero,
  and an agent that never had a key raises no `unmapped_at_expiry`, because none of its sessions could be proven.
- An exclusive role bound to two agents at the same time stops the run.

| Reason | When | Exclusive only | Severity |
|---|---|---|---|
| `missing_source_identity` | Bound role, no SourceIdentity | Yes | high |
| `session_name_mismatch` | `initial` role, name is not `H` | No | high |
| `role_not_bound` | `H` maps to an agent with no valid binding for the role | No | high |
| `unmapped_at_expiry` | SourceIdentity still unmapped at the deadline | Yes | medium |

Refused calls (`errorCode` set) raise no CLD-001 to CLD-003.

**CLD-002** fires on the IAM writes below when a bound role, an AWS service, or any role in a session proven to be
an agent's makes them: `AttachRolePolicy`, `AttachUserPolicy`, `AttachGroupPolicy`, `PutRolePolicy`,
`PutUserPolicy`, `PutGroupPolicy`, `CreatePolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`,
`CreateRole`, `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`,
`UpdateAssumeRolePolicy`, `AddUserToGroup`, `PutRolePermissionsBoundary`,
`DeleteRolePermissionsBoundary`, `PutUserPermissionsBoundary`, `DeleteUserPermissionsBoundary`.

**CLD-003 admin grants,** by anyone: attaching the AWS policies `AdministratorAccess` or `IAMFullAccess`, or
writing a policy that allows `*`, `*:*` or `iam:*` on every resource. "Everything except" (`NotAction`,
`NotResource`) counts as everything.

**Provisional:** CLD-001 fires above 25 resources in one call, counting EC2's nested lists
(`instancesSet.items`). No real traffic has been measured yet.

## 7. Severity and alerts

`critical` is only possible once `correlation` owns incidents.

- One stored scale: `low`, `medium`, `high`, `critical`. An alert records the highest severity it was sent
  for and only moves up. Keys are `INC-…[-generation]-<severity>`.
- `critical` needs a high AGT finding and a high CLD-001 to CLD-003 finding in the same proven session, whether or
  not the role was approved. CLD-004 alone is not enough: it says how a role was used, not what was done with it.
  No detector emits `critical`.
- A scheduled step that fails, or reports a problem, queues one `high` alert a day, key `STEP-<step>-<UTC day>`.
- Severity never falls by itself. An analyst can lower it with a reason (`detection.incidents.set_severity`),
  and it then rises only when the findings support something worse than before.

## 8. Retention

- The daily file is the unit. While an `open` or `investigating` incident uses any event in it as
  evidence, the file, its index rows and its processed marks are all kept. A finding stores 200 event IDs. One
  that reaches that number also keeps every file with an event of its AWS session, or of its agent, while it
  lasted.
- Removal is recorded in `log_retention_manifest` as `pending`, done, then marked `complete` together with
  dropping the checkpoint. A checkpointed file that is gone with no `pending` row is an integrity incident.
- A session row stays while a stored cloud event names its `H`. Its proof is stored with it, so it can still
  be checked after its log file is gone.
- An operator accepts a lost file with `python -m detection.run --acknowledge-missing FILE REASON`.

## 9. Evidence sources

Only `cloudtrail_cwl` and, when configured, `cloudtrail_cwl_data` reach the production cloud
evidence log. `csv_import`, `s3_export`, `mock`, `fixture` and `local` never do. Raw access-key IDs are
never stored, logged or shown; only their keyed digest is.

**Hashes.** `input_events_sha256` stays over exactly `event_id`, `timestamp`, `event_type`, `actor_type`,
`actor_id`, `source_ip`, `region`, `resource_type`, `action`, `risk_level` and `metadata`, serialized as
`_hash_events` does now. `input_events_sha256_v2` covers every field.

## 10. Correlation levels

To join: the same agent entity, and any part of the finding within `window_minutes` of the incident. The time limit
does not apply when the two make the incident `critical` (section 7): one attack stays one incident however long
it takes. That incident comes first, even when another is nearer; otherwise the better level wins, then the
nearer incident. Then the first row that matches:

| Situation | Result |
|---|---|
| Both sides have sessions, and the cloud `H` is not one of the incident's | Never join |
| Same session, `resolved` | Level 1 |
| Same session, `boundary_violation` | Level 2 |
| The incident has no session, or the finding was attributed only through an exclusive binding | Level 2 |

The level is worked out again on every run. A finding whose move was deferred has none.

**Provisional:** the delivery-delay allowance is 317 seconds, the longest delay [seen on AWS](aws-test-results.md), and
the pending deadline is 13 hours: two 6-hour intervals between detection runs, plus one. There is no
`correlation_lookback`: every run reads all findings that are kept.

## 11. Entities

`agent:<id>`, `aws-role:<issuer role ARN with path>`, `aws-user:<ARN>`,
`aws-root:<partition>:<account>`, `aws-service:<invokedBy>`,
`aws-other:<type>:<account or ->:<principalId or ->`. `principal_entity_id` never changes. Attribution is
not authorization: read `attribution_state` to know whether an action was allowed.

## 12. Schema ownership

- Only `reporting/migrations.py` creates tables. Released migrations are never edited.
- An empty database is built at the latest version. Code refuses to write to one that is behind or ahead
  of it.
- The owner setting lives in the database and starts as `detection`. The owner alone changes incidents and
  queues alerts, in one transaction under the incident lock.
- While `detection` is the owner, `correlation.run` is a rehearsal: it writes only `shadow_*` tables and
  `correlation_runs`.
- After a switch back to `detection`, incidents that hold cloud findings, or are about an AWS principal, are
  left as they are until the next switch.

## Acceptance tests

`tests/acceptance/test_unification.py` holds one test per required behaviour. The files beside it cover every attribution
state, join level, move, kill point and owner switch, on SQLite and PostgreSQL.
