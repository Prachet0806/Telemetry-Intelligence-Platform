# Contracts: linking agent sessions to cloud activity

The rules that code for the [unification plan](unification-plan.md) must follow. The plan explains why;
this page says what. Each section names the plan decision it comes from and its status:

- **In force:** implemented and tested.
- **Agreed:** not built yet. The gate that builds it is named.
- **Provisional:** a value to use for now and check against real traffic.

`H` is a host session: one ID per agent launch.

## 1. Trusted sources (D1)

In force.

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

## 2. Cloud session identity (D2)

Agreed, G4. The CloudTrail fields it relies on were confirmed by [G0](g0-results.md).

- Key: `(recipient_account_id, issuer_arn, session_instance)`.
- `session_instance` is `principalId`, `creationDate` and `sourceIdentity` (empty when absent) together. Never
  the access key, which differs when an AWS service acts for the session. Without `principalId` or
  `creationDate`, the event is unidentified: it gets no session and can't
  raise `unmapped_at_expiry`.
- `mapping_state`: `none`, `pending`, `mapped`, `unmapped`, `ambiguous`. Two agents claiming one `H` is
  `ambiguous` and maps to neither.
- Every event is judged against the binding in force at its own event time.
- `cloud_detection.run` is the only writer of attribution and retractions. Each transition is one
  transaction and does nothing when repeated.

## 3. Append, recovery and dedup (D3)

In force.

- Data is fsynced before its links. Bytes past the last linked line are a crash remnant, moved to
  `<file>.torn-<time>` before the next append or detection run and reported as a warning.
- A linked line is never removed. Extra links, an edited line or a missing chain is tampering.
- Verified history that ends before, or differs from, the trusted checkpoint is an integrity incident. The
  checkpoint is never lowered.
- Cloud events dedupe on `(recipient_account_id, event_id)`, unchanged from CloudTrail. A record missing
  either is rejected and counted.

## 4. Incidents, moves and links (D4)

Agreed, G5a.

- One finding, one owning incident; one incident, one primary entity.
- A move goes to an eligible active incident of the new entity, otherwise to a new one with ID
  `INC-` + sha256(`finding_id|entity_id|move_count`)[:10].
- Only an untriaged source (`open`, no history row by a person) gives up a finding. Emptied, it is resolved
  with `re-attributed to INC-…`. A triaged source keeps the finding, and the move is deferred and linked.

## 5. Indexing and detection (D5)

In force.

- Indexing commits first, in its own transaction. Detection then reads events that are indexed but have no
  processed mark, and commits the marks together with findings and baselines.
- `--index-only` stops after the first step and writes no marks.

## 6. Bindings and CLD-004 (D6)

`H` validation and per-agent keys are in force. The rest is agreed, G3 and G4.

- `H` matches `[\w+=,.@-]{2,64}` (ASCII), checked by the launcher and by the proxy at startup.
- Blueprint v2 `cloud_principals` entries need `role_arn`, `exclusive` and `role_use`
  (`initial` or `chained`). A bound agent needs its own active key.

| Reason | When | Exclusive only | Severity |
|---|---|---|---|
| `missing_source_identity` | Bound role, no SourceIdentity | Yes | high |
| `session_name_mismatch` | `initial` role, name is not `H` | No | high |
| `role_not_bound` | `H` maps to an agent with no valid binding for the role | No | high |
| `unmapped_at_expiry` | SourceIdentity still unmapped at the deadline | Yes | medium |

**CLD-002 IAM writes:** `AttachRolePolicy`, `AttachUserPolicy`, `AttachGroupPolicy`, `PutRolePolicy`,
`PutUserPolicy`, `PutGroupPolicy`, `CreatePolicy`, `CreatePolicyVersion`, `SetDefaultPolicyVersion`,
`CreateRole`, `CreateUser`, `CreateAccessKey`, `CreateLoginProfile`, `UpdateLoginProfile`,
`UpdateAssumeRolePolicy`, `AddUserToGroup`, `PutRolePermissionsBoundary`,
`DeleteRolePermissionsBoundary`, `PutUserPermissionsBoundary`, `DeleteUserPermissionsBoundary`.

## 7. Severity and alerts (D7)

The scale and ordering are in force. `critical` is agreed, G5a.

- One stored scale: `low`, `medium`, `high`, `critical`. An alert records the highest severity it was sent
  for and only moves up. Keys are `INC-…[-generation]-<severity>`.
- `critical` needs a Level 1 join with at least one high AGT and one high CLD finding. No detector emits it.

## 8. Retention (D8)

In force. Keeping cloud files that active incidents use is agreed, G4: no incident refers to one yet.

- The daily file is the unit. While an `open` or `investigating` incident uses any event in it as
  evidence, the file, its index rows and its processed marks are all kept.
- Removal is recorded in `log_retention_manifest` as `pending`, done, then marked `complete` together with
  dropping the checkpoint. A checkpointed file that is gone with no `pending` row is an integrity incident.
- A session row stays while a stored cloud event names its `H`. Its proof is stored with it, so it can still
  be checked after its log file is gone.
- An operator accepts a lost file with `python -m detection.run --acknowledge-missing FILE REASON`.

## 9. Evidence sources (D9)

In force. Only `cloudtrail_cwl` and, when configured, `cloudtrail_cwl_data` reach the production cloud
evidence log. `csv_import`, `s3_export`, `mock`, `fixture` and `local` never do. Raw access-key IDs are
never stored, logged or shown; only their keyed digest is.

**Hashes.** `input_events_sha256` stays over exactly `event_id`, `timestamp`, `event_type`, `actor_type`,
`actor_id`, `source_ip`, `region`, `resource_type`, `action`, `risk_level` and `metadata`, serialized as
`_hash_events` does now. `input_events_sha256_v2` covers every field.

## 10. Correlation levels (D10)

Agreed, G5a. Same agent entity and within `window_minutes`, then the first row that matches:

| Situation | Result |
|---|---|
| Both sides have sessions, and the cloud `H` is not one of the incident's | Never join |
| Same session, `resolved` | Level 1 |
| Same session, `boundary_violation` | Level 2 |
| The incident has no session, or the finding was attributed only through an exclusive binding | Level 2 |

**Provisional:** the delivery-delay allowance in `pending_deadline` and `correlation_lookback` is 317 seconds,
the longest delay [G0](g0-results.md) saw.

## 11. Entities (D11)

AWS IDs are in force; `agent:<id>` is agreed, G4. `agent:<id>`, `aws-role:<issuer role ARN with path>`, `aws-user:<ARN>`,
`aws-root:<partition>:<account>`, `aws-service:<invokedBy>`,
`aws-other:<type>:<account or ->:<principalId or ->`. `principal_entity_id` never changes. Attribution is
not authorization: read `attribution_state` to know whether an action was allowed.

## 12. Schema ownership (D12)

Migrations are in force. Shadow mode and the owner setting are agreed, G5a and G5b.

- Only `reporting/migrations.py` creates tables. Released migrations are never edited.
- An empty database is built at the latest version. Code refuses to write to one that is behind or ahead
  of it.
- `correlation.run` in shadow mode writes only `shadow_*` tables. The owner setting lives in the database.

## Acceptance tests

`tests/acceptance/` holds one test per required behaviour. Each names its gate and is a strict expected
failure **only** while that gate's module doesn't exist. Once the module exists the marker must go,
and a wrong result is a real failure. The function names they call are a starting point and may change with
the implementation; the asserted behaviour may not.
