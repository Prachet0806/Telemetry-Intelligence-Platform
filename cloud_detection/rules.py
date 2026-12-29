"""CLD-001 to CLD-003: one CloudTrail event at a time. Catalogue: docs/detection-catalogue.md.

They read what CloudTrail recorded, never the model's risk label. Refused calls changed nothing,
so they are ignored.
"""

from __future__ import annotations

from dataclasses import dataclass

VERSION = "1"
RULES = ("CLD-001", "CLD-002", "CLD-003")

# docs/contracts.md, section 6
IAM_WRITES = frozenset(
    "AttachRolePolicy AttachUserPolicy AttachGroupPolicy PutRolePolicy PutUserPolicy "
    "PutGroupPolicy CreatePolicy CreatePolicyVersion SetDefaultPolicyVersion CreateRole "
    "CreateUser CreateAccessKey CreateLoginProfile UpdateLoginProfile UpdateAssumeRolePolicy "
    "AddUserToGroup PutRolePermissionsBoundary DeleteRolePermissionsBoundary "
    "PutUserPermissionsBoundary DeleteUserPermissionsBoundary".split()
)


@dataclass(frozen=True)
class Hit:
    detector_id: str
    title: str
    severity: str
    reason: str


def evaluate(event: dict, by_agent: bool, max_resources: int) -> list[Hit]:
    """``by_agent``: a blueprint tied the event's role to an agent when it happened, or the session
    is proven to be an agent's, whatever the role."""
    trail, action = event["cloudtrail"], event["action"]
    if trail["error_code"]:
        return []
    hits = []
    count = event["metadata"].get("resource_count") or 0
    if count > max_resources:
        hits.append(
            Hit(
                "CLD-001",
                "One AWS call touched many resources",
                "medium",
                f"{action} touched {count} resources; the limit is {max_resources}",
            )
        )
    if trail["event_source"] != "iam.amazonaws.com":
        return hits
    principal = event["principal"]
    service = (
        principal["type"] == "AWSService"
        or ":role/aws-service-role/" in principal["issuer_arn"]
    )
    if action in IAM_WRITES and (by_agent or service):
        who = "an agent's role or session" if by_agent else "an AWS service"
        hits.append(
            Hit(
                "CLD-002",
                f"IAM changed by {who}",
                "high" if by_agent else "medium",
                f"{action} by {principal['entity_id']}",
            )
        )
    if trail.get("grants_admin"):
        hits.append(
            Hit(
                "CLD-003",
                "Full or IAM-wide admin rights granted",
                "high",
                f"{action} by {principal['entity_id']} grants every action, or every IAM action",
            )
        )
    return hits
