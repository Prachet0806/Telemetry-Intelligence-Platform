# AWS deployer guide: tying an agent to its AWS session

What whoever launches agents must set up so that TIP can say which agent made a CloudTrail call.

The role and SourceIdentity behaviour below was confirmed on real AWS ([results](g0-results.md)). TIP reads
it with `python -m cloud_detection.run`, once a blueprint
[lists the role](agent-security.md#3-declare-what-the-agent-may-do).

## Who does what

| Party | Responsibility |
|---|---|
| Launcher | Generates one ID per agent launch (`H`), passes it to every proxy and to AWS |
| AWS administrator | Role trust policies, CloudTrail, log delivery |
| GenAI IAM Governance | Which role belongs to which agent |
| TIP | Compares what happened with what was approved. It changes nothing in AWS |

TIP trusts the launcher. One that puts the same wrong ID in both places can't be detected.

## At each launch

1. Generate `H`: a new UUID4 works. It must match `[\w+=,.@-]{2,64}`.
2. Start every proxy of that launch with `TIP_HOST_SESSION=H`. A proxy refuses to start on an invalid
   value. An HTTP proxy shared between launches must run without it.
3. Assume the agent's role with `RoleSessionName=H` and `SourceIdentity=H`.
4. When credentials are refreshed, keep `H`. When the agent process is relaunched, generate a new one.

The agent must never hold the log key or choose `H`.

## Trust policies

For the role the launcher assumes first:

```json
{
  "Effect": "Allow",
  "Principal": {"AWS": "arn:aws:iam::111122223333:role/launcher"},
  "Action": ["sts:AssumeRole", "sts:SetSourceIdentity"],
  "Condition": {"StringLike": {"sts:SourceIdentity": "*"}}
}
```

The condition makes a call without a SourceIdentity fail. Narrow the pattern if your IDs have a prefix.

For a role assumed **from** that role, use `aws:SourceIdentity` in the condition. `sts:SetSourceIdentity`
is needed there too, in the trust policy and in the calling role's own permissions. The identity carries
over by itself, and the caller can pick a new session name.

## Check it against real AWS (G0)

`scripts/aws_spike.py` creates a small, separate set of resources, makes allowed and denied calls, and
records what CloudTrail delivered.

1. `python scripts/aws_spike.py plan` lists exactly what would be created, and the cost.
2. `setup --account <id>`. Wait 5 minutes for the trail to start recording, then
   `exercise --account <id>`.
3. `console-url --account <id>` prints a one-time sign-in link. Open it, view the S3 bucket list, sign out.
   Anyone with the link can use that limited role for an hour, so don't share it.
4. After about 20 minutes, `collect` writes redacted fixtures and `docs/g0-results.md`. Read both before
   committing.
5. For delivery delay, leave `tick --account <id> --hours 50` running, then use `delays`. It reports p99
   only with enough independent samples. `delays --log-group <name>` reads an existing log group instead
   and changes nothing.
6. `teardown --account <id>` deletes everything `setup` created.

The account ID is required on every command that changes AWS, and must match the credentials in use.
