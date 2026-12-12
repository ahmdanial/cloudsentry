"""S3 storage permission and public access checks."""

from __future__ import annotations

from typing import Any, Iterable

from cloudsentry.rules import Finding, check
from cloudsentry.snapshot import DatasetUnavailable, Snapshot, is_error

BPA_FLAGS = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
PUBLIC_GRANTEES = {
    "http://acs.amazonaws.com/groups/global/AllUsers": "AllUsers",
    "http://acs.amazonaws.com/groups/global/AuthenticatedUsers": "AuthenticatedUsers",
}


def _bpa_state(config: dict[str, Any] | None) -> dict[str, bool]:
    config = config or {}
    return {flag: bool(config.get(flag, False)) for flag in BPA_FLAGS}


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def _effective_flag(snapshot: Snapshot, bucket: dict[str, Any], flag: str) -> bool | None:
    """Whether a BPA flag is in force for the bucket (account OR bucket level).

    Returns None when it cannot be determined because a setting was not collected.
    """
    try:
        account = snapshot.get("s3.account_public_access_block")
    except DatasetUnavailable:
        account = None
        account_unknown = True
    else:
        account_unknown = False
    bucket_config = bucket["public_access_block"]
    if (account or {}).get(flag) or (not is_error(bucket_config) and (bucket_config or {}).get(flag)):
        return True
    if account_unknown or is_error(bucket_config):
        return None
    return False


@check("CS-S3-001")
def account_block_public_access(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    config = snapshot.get("s3.account_public_access_block")
    state = _bpa_state(config)
    evidence = {"configured": config is not None, **state}
    disabled = [flag for flag, on in state.items() if not on]
    resource = snapshot.account_id
    if disabled:
        yield Finding.failed(resource, f"Account-level Block Public Access disabled: {', '.join(disabled)}", evidence)
    else:
        yield Finding.passed(resource, "All account-level Block Public Access settings are enabled", evidence)


@check("CS-S3-002")
def bucket_block_public_access(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for bucket in snapshot.get("s3.buckets"):
        config = bucket["public_access_block"]
        if is_error(config):
            yield Finding.error(bucket["arn"], config)
            continue
        state = _bpa_state(config)
        disabled = [flag for flag, on in state.items() if not on]
        evidence = {"bucket": bucket["name"], "configured": config is not None, **state}
        if disabled:
            yield Finding.failed(
                bucket["arn"], f"Bucket '{bucket['name']}' Block Public Access disabled: {', '.join(disabled)}",
                evidence,
            )
        else:
            yield Finding.passed(bucket["arn"], f"Bucket '{bucket['name']}' blocks all public access", evidence)


@check("CS-S3-003")
def bucket_public_acl(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for bucket in snapshot.get("s3.buckets"):
        grants = bucket["acl_grants"]
        if is_error(grants):
            yield Finding.error(bucket["arn"], grants)
            continue
        public = [
            {"grantee": PUBLIC_GRANTEES[g["Grantee"]["URI"]], "permission": g.get("Permission")}
            for g in grants
            if g.get("Grantee", {}).get("URI") in PUBLIC_GRANTEES
        ]
        evidence = {"bucket": bucket["name"], "public_grants": public,
                    "ignore_public_acls_in_force": _effective_flag(snapshot, bucket, "IgnorePublicAcls")}
        if public:
            summary = ", ".join(f"{p['grantee']}:{p['permission']}" for p in public)
            yield Finding.failed(bucket["arn"], f"Bucket '{bucket['name']}' ACL grants public access ({summary})",
                                 evidence)
        else:
            yield Finding.passed(bucket["arn"], f"Bucket '{bucket['name']}' ACL has no public grants", evidence)


@check("CS-S3-004")
def bucket_public_policy(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for bucket in snapshot.get("s3.buckets"):
        is_public = bucket["policy_is_public"]
        if is_error(is_public):
            yield Finding.error(bucket["arn"], is_public)
            continue
        evidence = {"bucket": bucket["name"], "PolicyStatus.IsPublic": is_public,
                    "restrict_public_buckets_in_force": _effective_flag(snapshot, bucket, "RestrictPublicBuckets")}
        if is_public:
            yield Finding.failed(bucket["arn"], f"Bucket '{bucket['name']}' policy grants public access", evidence)
        else:
            yield Finding.passed(bucket["arn"], f"Bucket '{bucket['name']}' policy is not public", evidence)


def _denies_insecure_transport(statement: dict[str, Any]) -> bool:
    if statement.get("Effect") != "Deny":
        return False
    principal = statement.get("Principal")
    if principal != "*" and not (isinstance(principal, dict) and "*" in _as_list(principal.get("AWS"))):
        return False
    if not {"s3:*", "*"} & set(_as_list(statement.get("Action"))):
        return False
    for operator, conditions in (statement.get("Condition") or {}).items():
        if operator not in ("Bool", "BoolIfExists"):
            continue
        for key, value in conditions.items():
            # IAM condition keys are case-insensitive; values may be strings, booleans or lists.
            if key.lower() == "aws:securetransport" and any(str(v).lower() == "false" for v in _as_list(value)):
                return True
    return False


@check("CS-S3-005")
def bucket_deny_http(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for bucket in snapshot.get("s3.buckets"):
        policy = bucket["policy"]
        if is_error(policy):
            yield Finding.error(bucket["arn"], policy)
            continue
        statements = _as_list((policy or {}).get("Statement"))
        compliant = [s.get("Sid", f"#{i}") for i, s in enumerate(statements) if _denies_insecure_transport(s)]
        evidence = {"bucket": bucket["name"], "has_policy": policy is not None, "deny_http_statements": compliant}
        if compliant:
            yield Finding.passed(bucket["arn"], f"Bucket '{bucket['name']}' denies HTTP requests", evidence)
        else:
            yield Finding.failed(bucket["arn"], f"Bucket '{bucket['name']}' does not deny HTTP requests", evidence)


@check("CS-S3-007")
def bucket_versioning(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for bucket in snapshot.get("s3.buckets"):
        versioning = bucket["versioning"]
        if is_error(versioning):
            yield Finding.error(bucket["arn"], versioning)
            continue
        status = versioning.get("Status")
        evidence = {"bucket": bucket["name"], "versioning_status": status or "Never enabled"}
        if status == "Enabled":
            yield Finding.passed(bucket["arn"], f"Bucket '{bucket['name']}' has versioning enabled", evidence)
        else:
            yield Finding.failed(bucket["arn"], f"Bucket '{bucket['name']}' versioning is "
                                                f"{(status or 'not enabled').lower()}", evidence)