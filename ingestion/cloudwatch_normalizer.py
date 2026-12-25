# ingestion/cloudwatch_normalizer.py
"""
CloudTrail → platform internal schema normalizer.

CloudTrail log events have a very different shape to the platform's
internal event format.  This module provides a pure-function mapping
layer so neither the connector nor downstream pipeline code needs to
know about CloudTrail specifics.
"""

from __future__ import annotations

import hashlib
import json
import logging
import re
from datetime import datetime, timezone
from typing import Any

from ingestion.agent_events import evidence_digest

logger = logging.getLogger(__name__)

_IAM_ACTIONS = {
    "AttachRolePolicy",
    "DetachRolePolicy",
    "CreateRole",
    "DeleteRole",
    "UpdateRole",
    "UpdateAssumeRolePolicy",
    "CreateUser",
    "DeleteUser",
    "AttachUserPolicy",
    "DetachUserPolicy",
    "PutRolePolicy",
    "PutUserPolicy",
    "DeleteRolePolicy",
    "DeleteUserPolicy",
    "CreateAccessKey",
    "UpdateAccessKey",
    "DeleteAccessKey",
    "CreateGroup",
    "AddUserToGroup",
    "RemoveUserFromGroup",
    "CreatePolicy",
    "DeletePolicy",
    "AttachGroupPolicy",
    "DetachGroupPolicy",
    "EnableMFADevice",
    "DeactivateMFADevice",
    "UpdateLoginProfile",
    "DeleteLoginProfile",
}

_AUTH_ACTIONS = {
    "ConsoleLogin",
    "AssumeRole",
    "AssumeRoleWithSAML",
    "AssumeRoleWithWebIdentity",
    "GetSessionToken",
    "GetFederationToken",
}


def _derive_event_type(event_name: str) -> str:
    if event_name in _IAM_ACTIONS:
        return "iam_change"
    if event_name in _AUTH_ACTIONS:
        return "auth"
    return "api_call"


def _derive_actor_type(user_identity: dict | None) -> str:
    """Map CloudTrail userIdentity.type to platform actor_type."""
    if not isinstance(user_identity, dict):
        return "human"
    identity_type = str(user_identity.get("type", "")).lower()
    if identity_type in (
        "role",
        "assumerole",
        "assumedrole",
        "federateduser",
        "webidentityuser",
        "awsservice",
        "awsaccount",
    ):
        return "service"
    if identity_type == "root":
        return "human"  # root is a human-privileged identity, scored via admin scope
    return "human"


def _label_jitter(event_id: str) -> int:
    """
    Deterministic pseudo-noise in {-1, 0, +1} derived from the event id.

    The same event always maps to the same value (stable across replays),
    but the risk label stops being a pure function of the fields that also
    become ML features. Without this, a classifier trained to predict
    risk_level would simply re-derive this module's scoring rule and its
    evaluation metrics would be meaningless.
    """
    digest = hashlib.sha256(event_id.encode()).hexdigest()
    return int(digest, 16) % 3 - 1


def _derive_risk_level(
    event_name: str,
    actor_type: str,
    policy_scope: str,
    resource_count: int,
    timestamp_hour: int,
    event_id: str = "",
) -> str:
    score = 0
    if actor_type == "service":
        score += 1
    if event_name in _IAM_ACTIONS:
        score += 2
    if policy_scope == "admin":
        score += 2
    if resource_count > 20:
        score += 2
    if timestamp_hour < 6 or timestamp_hour > 22:
        score += 1

    # Break label/feature circularity (see _label_jitter).
    score += _label_jitter(event_id)

    if score >= 6:
        return "high"
    if score >= 3:
        return "medium"
    return "low"


def _derive_policy_scope(event_name: str, request_params: dict | None) -> str:
    """Infer policy scope from action name and request parameters."""
    rp = request_params if isinstance(request_params, dict) else {}
    policy_arn = str(rp.get("policyArn", "")).lower()

    if "administrat" in policy_arn or event_name in {
        "CreateRole",
        "AttachRolePolicy",
        "PutRolePolicy",
        "CreatePolicy",
        "UpdateAssumeRolePolicy",
    }:
        return "admin"
    if (
        "read" in policy_arn
        or event_name.startswith(("Describe", "List", "Get", "Head", "Search"))
        or event_name in {"GetObject", "ListBuckets"}
    ):
        return "read"
    return "write"


_SOURCE_TO_RESOURCE = {
    "iam.amazonaws.com": "iam_role",
    "s3.amazonaws.com": "s3_bucket",
    "ec2.amazonaws.com": "ec2_instance",
    "lambda.amazonaws.com": "lambda_function",
    "sts.amazonaws.com": "iam_role",
    "cloudtrail.amazonaws.com": "cloudtrail",
    "logs.amazonaws.com": "cloudwatch_logs",
}


def _derive_resource_type(event_source: str) -> str:
    return _SOURCE_TO_RESOURCE.get(event_source, "aws_resource")


_ARRAY_PARAM_KEYS = (
    "resources",
    "items",
    "members",
    "roles",
    "users",
    "groups",
    "policyArnList",
    "userNameList",
    "groupNameList",
    "roleNameList",
)


def _extract_resource_count(request_params: dict | list | None) -> int:
    """
    Heuristically estimate how many resources an event touched.

    CloudTrail requestParameters is usually a dict; count array-valued
    fields that typically represent a set of resources. Falls back to 1.
    Never uses dict key-count as a resource proxy.
    """
    if not request_params:
        return 1
    if isinstance(request_params, list):
        return max(1, len(request_params))
    if not isinstance(request_params, dict):
        return 1
    for key in _ARRAY_PARAM_KEYS:
        value = request_params.get(key)
        if isinstance(value, list) and value:
            return min(len(value), 1_000_000)
    # Explicit single-resource fields
    for key in (
        "roleName",
        "userName",
        "groupName",
        "policyArn",
        "bucketName",
        "instanceId",
        "functionName",
    ):
        if request_params.get(key):
            return 1
    return 1


_KEY_ID = re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{8,}\b")


def hide_key_ids(text: str) -> str:
    """Replace access-key IDs by a short keyed digest: enough to compare, not to use."""
    return _KEY_ID.sub(lambda m: f"key-{evidence_digest(m[0])[0][:16]}", text)


def _str(value: Any) -> str:
    return value if isinstance(value, str) else ""


def principal_of(identity: dict) -> dict[str, str]:
    """Who made the call, and in which role session (docs/contracts.md, sections 2 and 11).

    Missing values are ``""``. ``session_instance`` never uses the access key: it differs when an
    AWS service acts for the session.
    """
    kind = _str(identity.get("type"))
    arn, account = _str(identity.get("arn")), _str(identity.get("accountId"))
    principal_id = _str(identity.get("principalId"))
    invoked_by = _str(identity.get("invokedBy"))
    context = identity.get("sessionContext")
    context = context if isinstance(context, dict) else {}
    issuer = context.get("sessionIssuer")
    issuer_arn = _str(issuer.get("arn")) if isinstance(issuer, dict) else ""
    attributes = context.get("attributes")
    started = (
        _str(attributes.get("creationDate")) if isinstance(attributes, dict) else ""
    )
    source_identity = _str(context.get("sourceIdentity"))
    role = kind == "AssumedRole" and issuer_arn
    if role:
        entity = f"aws-role:{issuer_arn}"
    elif kind == "IAMUser" and arn:
        entity = f"aws-user:{arn}"
    elif kind == "Root" and account:
        partition = arn.split(":")[1] if arn.count(":") > 1 else "aws"
        entity = f"aws-root:{partition}:{account}"
    elif kind == "AWSService" and invoked_by:
        entity = f"aws-service:{invoked_by}"
    else:
        entity = f"aws-other:{kind or '-'}:{account or '-'}:{principal_id or '-'}"
    key = _str(identity.get("accessKeyId"))
    digest, method = evidence_digest(key) if key else ("", "")
    return {
        "type": kind,
        "entity_id": entity,
        "issuer_arn": issuer_arn if role else "",
        "session_name": principal_id.partition(":")[2] if role else "",
        "source_identity": source_identity,
        "session_instance": f"{principal_id}|{started}|{source_identity}"
        if role and principal_id and started
        else "",
        "invoked_by": invoked_by,
        "access_key_digest": digest,
        "access_key_digest_method": method,
    }


_NAMED_RESOURCES = (
    "roleName",
    "roleArn",
    "userName",
    "groupName",
    "policyArn",
    "policyName",
    "bucketName",
    "instanceId",
    "functionName",
    "accessKeyId",
)


def resources_of(raw: dict, params: dict | list) -> list[dict[str, str]]:
    """What the call touched: CloudTrail's own list, then the names in its parameters."""
    listed = raw.get("resources")
    found = [
        {"type": _str(r.get("type")), "id": hide_key_ids(_str(r.get("ARN")))}
        for r in (listed if isinstance(listed, list) else [])
        if isinstance(r, dict) and _str(r.get("ARN"))
    ]
    if isinstance(params, dict):
        found += [
            {"type": name, "id": hide_key_ids(params[name])}
            for name in _NAMED_RESOURCES
            if _str(params.get(name))
        ]
    return found


def normalize_cloudtrail_event(raw: dict[str, Any]) -> dict[str, Any] | None:
    """
    Map a single raw CloudTrail event dict to the platform's internal schema.

    Returns None for events that cannot be meaningfully mapped (missing
    required fields).  Callers should filter out None values.

    Parameters
    ----------
    raw : dict
        A single CloudTrail event record (from the Records[] array).

    Returns
    -------
    dict matching the platform schema, or None if the event should be skipped.
    """
    try:
        if not isinstance(raw, dict):
            return None
        event_name = raw.get("eventName", "")
        event_source = raw.get("eventSource", "")
        aws_region = raw.get("awsRegion", "us-east-1")
        # "0.0.0.0" is a default source-IP value, not a bind address.
        source_ip = raw.get("sourceIPAddress", "0.0.0.0")  # nosec B104
        timestamp_str = raw.get("eventTime", "")
        user_identity = raw.get("userIdentity", {})
        if not isinstance(user_identity, dict):
            user_identity = {}
        request_params = raw.get("requestParameters") or {}
        if not isinstance(request_params, (dict, list)):
            request_params = {}

        if not event_name or not timestamp_str:
            return None

        # Stable event_id: prefer CloudTrail eventID; otherwise hash the full
        # canonical record (not just ts+name+ip, which collides on bulk calls).
        event_id = raw.get("eventID")
        if not event_id:
            canonical = json.dumps(
                raw, sort_keys=True, separators=(",", ":"), default=str
            )
            event_id = hashlib.sha256(canonical.encode()).hexdigest()[:36]

        actor_type = _derive_actor_type(user_identity)
        actor_id = (
            user_identity.get("userName")
            or user_identity.get("principalId")
            or user_identity.get("accountId")
            or "unknown"
        )
        if not isinstance(actor_id, str) or not actor_id:
            actor_id = "unknown"

        event_type = _derive_event_type(event_name)
        resource_type = _derive_resource_type(event_source)

        # Extract resource count from request parameters heuristically
        resource_count = _extract_resource_count(request_params)

        # Parse timestamp hour for off-hours detection (fail-closed: skip
        # events with unparseable timestamps rather than hiding signal).
        try:
            event_time = datetime.fromisoformat(timestamp_str.replace("Z", "+00:00"))
            ts_hour = event_time.hour
        except (ValueError, AttributeError):
            return None

        policy_scope = _derive_policy_scope(
            event_name, request_params if isinstance(request_params, dict) else None
        )

        risk_level = _derive_risk_level(
            event_name,
            actor_type,
            policy_scope,
            resource_count,
            ts_hour,
            event_id=event_id,
        )

        # login_success is only meaningful for ConsoleLogin; otherwise None
        # (conflating throttling errors with auth failures hid real signals).
        if event_name == "ConsoleLogin":
            response = raw.get("responseElements")
            response_status = (
                str(response.get("ConsoleLogin", "")).strip().lower()
                if isinstance(response, dict)
                else ""
            )
            login_success = (
                raw.get("errorCode") is None and response_status != "failure"
            )
        else:
            login_success = True

        return {
            "event_id": event_id,
            "timestamp": timestamp_str,
            "event_type": event_type,
            "actor_type": actor_type,
            "actor_id": actor_id,
            "source_ip": source_ip,
            "region": aws_region,
            "resource_type": resource_type,
            "action": event_name,
            "risk_level": risk_level,
            "metadata": {
                "policy_scope": policy_scope,
                "resource_count": resource_count,
                "login_success": login_success,
            },
            # Added for attribution. The fields above keep their exact values, because the
            # models and the original input hash depend on them.
            "event_time_utc": (
                event_time
                if event_time.tzinfo
                else event_time.replace(tzinfo=timezone.utc)
            )
            .astimezone(timezone.utc)
            .isoformat(timespec="microseconds"),
            "recipient_account_id": _str(raw.get("recipientAccountId")),
            "principal": principal_of(user_identity),
            "resources": resources_of(raw, request_params),
        }

    except Exception as exc:
        logger.debug("Failed to normalize CloudTrail event: %s", exc)
        return None


def normalize_cloudtrail_batch(
    raw_events: list[dict[str, Any]],
) -> list[dict[str, Any]]:
    """
    Normalize a list of raw CloudTrail events, dropping any that fail.

    Returns
    -------
    list[dict] — only successfully normalized events.
    """
    normalized = [normalize_cloudtrail_event(e) for e in raw_events]
    valid = [e for e in normalized if e is not None]
    skipped = len(raw_events) - len(valid)
    if skipped:
        logger.info("Skipped %d CloudTrail events during normalization.", skipped)
    return valid
