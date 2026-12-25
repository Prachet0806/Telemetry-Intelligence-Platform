# G0 results: what CloudTrail records

Two runs in us-east-1, on 2026-12-22 and 2026-12-24, with
[`scripts/aws_spike.py`](../scripts/aws_spike.py). Everything they created was deleted afterwards. The numbers below are
from the second run, where the trail was already recording; the first gave the same answers.

## Role tests

Same result in both runs.

| Case | Expected | Result |
|---|---|---|
| First role, SourceIdentity set | Allowed | Allowed |
| First role, no SourceIdentity | Refused | Refused (`AccessDenied`) |
| First role, SourceIdentity outside the allowed pattern | Refused | Refused (`AccessDenied`) |
| Chained role, new session name, no identity passed | Allowed | Allowed |
| Chained role, same identity passed again (first run only) | Allowed | Allowed |
| Chained role, different identity | Refused | Refused (`ValidationError`: "The source identity is already set for this assume role session") |
| Chained role without `sts:SetSourceIdentity` in its trust policy | Refused | Refused (`AccessDenied`) |
| Same role and session name again, as in a refresh | Allowed | Allowed, with a new access key and start time |
| Second role with the same name under another path | Refused | Refused (`EntityAlreadyExists`) |

## Fields, by event class

Each cell is how many of that class's events carry the field. `AssumeRole` events are made by the
**caller**, so the first hop has no session of its own. Refused calls are included.

| Event class | Events | issuer ARN | sourceIdentity | session name | principalId | accessKeyId | creationDate | recipientAccountId | eventID |
|---|---|---|---|---|---|---|---|---|---|
| AssumeRole | 7 | 2 | 2 | 2 | 7 | 7 | 2 | 7 | 7 |
| console session | 5 | 5 | 5 | 5 | 5 | 5 | 5 | 5 | 5 |
| console sign-in | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 | 2 |
| data | 3 | 3 | 3 | 3 | 3 | 3 | 3 | 3 | 3 |
| management | 5 | 4 | 4 | 4 | 5 | 5 | 4 | 5 | 5 |
| through another service | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 | 1 |

## Findings

1. **SourceIdentity survives chaining**, and the session name doesn't: the chained session appears as
   `renamed-by-caller` with the original identity.
2. **The issuer ARN includes the role's path** and equals the role's ARN exactly.
3. **An access key does not identify a session.** One console session used five. A call S3 made to KMS for a session
   used another. `principalId`, `creationDate` and SourceIdentity stayed the same each time, and still told
   apart two sessions with the same name, so D2 uses those three.
4. **A console session carries SourceIdentity**, on the sign-in event and on what follows. Not every console call
   is marked `sessionCredentialFromConsole`: listing the S3 buckets wasn't.
5. **An attempt to change the identity is never recorded.** It was missing in both runs, from the trail and from
   event history. Don't build a detector that expects it.
6. **A refused `AssumeRole` event has no request parameters**, so the role asked for is not in a structured
   field.
7. **A new trail misses management events at first**, for between one and two minutes here. After that every call we
   made arrived, except the one in finding 5, and none arrived twice.

## Delivery delay

From the event to CloudWatch Logs. Events of a class within one minute count as one sample.

| Event class | Events | Samples | p50 | p95 | p99 | Allowance |
|---|---|---|---|---|---|---|
| AssumeRole | 15 | 10 | 64 s | 132 s | too few | 132 s (longest seen, provisional) |
| console session | 5 | 1 | 126 s | 126 s | too few | 126 s (longest seen, provisional) |
| console sign-in | 2 | 2 | 146 s | 146 s | too few | 146 s (longest seen, provisional) |
| data | 12 | 10 | 308 s | 317 s | too few | 317 s (longest seen, provisional) |
| management | 13 | 10 | 94 s | 134 s | too few | 134 s (longest seen, provisional) |
| through another service | 1 | 1 | 35 s | 35 s | too few | 35 s (longest seen, provisional) |

The longest is 317 seconds, for data events. A published p99 needs 299 samples, so the plan uses 317 seconds as a
provisional allowance. G0 was closed on that basis on 2026-12-24.

Redacted events from the second run: `tests/fixtures/cloudtrail/`.
