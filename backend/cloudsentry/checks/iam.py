"""IAM checks."""

from __future__ import annotations

from datetime import datetime, timedelta
from typing import Any, Iterable

from cloudsentry.rules import Finding, check
from cloudsentry.snapshot import Snapshot, is_error

ROOT_USER = "<root_account>"
ROOT_USAGE_WINDOW_DAYS = 90
UNUSED_CREDENTIAL_DAYS = 45
KEY_ROTATION_DAYS = 90
MIN_PASSWORD_LENGTH = 14
PASSWORD_REUSE_PREVENTION = 24


def _root_arn(snapshot: Snapshot) -> str:
    return f"arn:aws:iam::{snapshot.account_id}:root"


@check("CS-IAM-001")
def root_access_keys(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    keys = snapshot.get("iam.account_summary").get("AccountAccessKeysPresent", 0)
    evidence = {"AccountAccessKeysPresent": keys}
    if keys > 0:
        yield Finding.failed(_root_arn(snapshot), "The root user has active access keys", evidence)
    else:
        yield Finding.passed(_root_arn(snapshot), "The root user has no access keys", evidence)


@check("CS-IAM-002")
def root_mfa(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    enabled = snapshot.get("iam.account_summary").get("AccountMFAEnabled", 0)
    evidence = {"AccountMFAEnabled": enabled}
    if enabled == 1:
        yield Finding.passed(_root_arn(snapshot), "MFA is enabled for the root user", evidence)
    else:
        yield Finding.failed(_root_arn(snapshot), "MFA is not enabled for the root user", evidence)


@check("CS-IAM-006")
def console_users_mfa(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for row in snapshot.get("iam.credential_report"):
        if row["user"] == ROOT_USER or not row["password_enabled"]:
            continue  # root is covered by CS-IAM-002; users without a password have no console access
        evidence = {"user": row["user"], "password_enabled": True, "mfa_active": row["mfa_active"]}
        if row["mfa_active"]:
            yield Finding.passed(row["arn"], f"Console user '{row['user']}' has MFA enabled", evidence)
        else:
            yield Finding.failed(row["arn"], f"Console user '{row['user']}' has no MFA device", evidence)


def _iso(value: datetime | None) -> str | None:
    return value.isoformat() if value else None


def _users(snapshot: Snapshot) -> list[dict[str, Any]]:
    return [r for r in snapshot.get("iam.credential_report") if r["user"] != ROOT_USER]


def _active_keys(row: dict[str, Any]) -> list[int]:
    return [n for n in (1, 2) if row.get(f"access_key_{n}_active")]


@check("CS-IAM-003")
def root_recent_usage(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    root = next((r for r in snapshot.get("iam.credential_report") if r["user"] == ROOT_USER), None)
    if root is None:
        return
    cutoff = snapshot.collected_at - timedelta(days=ROOT_USAGE_WINDOW_DAYS)
    uses = {
        "password_last_used": root.get("password_last_used"),
        "access_key_1_last_used_date": root.get("access_key_1_last_used_date"),
        "access_key_2_last_used_date": root.get("access_key_2_last_used_date"),
    }
    recent = {k: v for k, v in uses.items() if v and v >= cutoff}
    evidence = {k: _iso(v) for k, v in uses.items()} | {"window_days": ROOT_USAGE_WINDOW_DAYS}
    if recent:
        last = max(recent.values())
        yield Finding.failed(_root_arn(snapshot), f"The root user was used on {last.date().isoformat()}", evidence)
    else:
        yield Finding.passed(_root_arn(snapshot), f"The root user was not used in the last "
                                                  f"{ROOT_USAGE_WINDOW_DAYS} days", evidence)


@check("CS-IAM-004")
def password_min_length(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    policy = snapshot.get("iam.password_policy")
    length = (policy or {}).get("MinimumPasswordLength")
    evidence = {"policy_configured": policy is not None, "MinimumPasswordLength": length,
                "required": MIN_PASSWORD_LENGTH}
    if policy is None:
        yield Finding.failed(snapshot.account_id, "No IAM account password policy is configured", evidence)
    elif (length or 0) < MIN_PASSWORD_LENGTH:
        yield Finding.failed(snapshot.account_id, f"Minimum password length is {length} (requires "
                                                  f"{MIN_PASSWORD_LENGTH})", evidence)
    else:
        yield Finding.passed(snapshot.account_id, f"Minimum password length is {length}", evidence)


@check("CS-IAM-005")
def password_reuse(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    policy = snapshot.get("iam.password_policy")
    reuse = (policy or {}).get("PasswordReusePrevention")
    evidence = {"policy_configured": policy is not None, "PasswordReusePrevention": reuse,
                "required": PASSWORD_REUSE_PREVENTION}
    if (reuse or 0) < PASSWORD_REUSE_PREVENTION:
        yield Finding.failed(snapshot.account_id, f"Password reuse prevention is {reuse or 'not set'} "
                                                  f"(requires {PASSWORD_REUSE_PREVENTION})", evidence)
    else:
        yield Finding.passed(snapshot.account_id, f"Password reuse prevention remembers {reuse} passwords", evidence)


def _last_activity(used: datetime | None, created: datetime | None) -> datetime | None:
    # A credential that was never used is judged from its creation time.
    return used or created


@check("CS-IAM-007")
def unused_credentials(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    cutoff = snapshot.collected_at - timedelta(days=UNUSED_CREDENTIAL_DAYS)
    for row in _users(snapshot):
        credentials = {}
        if row["password_enabled"]:
            credentials["password"] = _last_activity(row.get("password_last_used"), row.get("user_creation_time"))
        for n in _active_keys(row):
            credentials[f"access_key_{n}"] = _last_activity(row.get(f"access_key_{n}_last_used_date"),
                                                            row.get(f"access_key_{n}_last_rotated"))
        if not credentials:
            continue
        stale = sorted(name for name, last in credentials.items() if last is None or last < cutoff)
        evidence = {"user": row["user"], "last_activity": {k: _iso(v) for k, v in credentials.items()},
                    "stale_credentials": stale, "threshold_days": UNUSED_CREDENTIAL_DAYS}
        if stale:
            yield Finding.failed(row["arn"], f"User '{row['user']}' has credentials unused for "
                                             f"{UNUSED_CREDENTIAL_DAYS}+ days: {', '.join(stale)}", evidence)
        else:
            yield Finding.passed(row["arn"], f"All active credentials of '{row['user']}' were used recently", evidence)


@check("CS-IAM-008")
def multiple_active_keys(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for row in _users(snapshot):
        active = _active_keys(row)
        if not active:
            continue
        evidence = {"user": row["user"], "active_access_keys": len(active)}
        if len(active) > 1:
            yield Finding.failed(row["arn"], f"User '{row['user']}' has {len(active)} active access keys", evidence)
        else:
            yield Finding.passed(row["arn"], f"User '{row['user']}' has one active access key", evidence)


@check("CS-IAM-009")
def access_key_rotation(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    cutoff = snapshot.collected_at - timedelta(days=KEY_ROTATION_DAYS)
    for row in _users(snapshot):
        keys = {f"access_key_{n}": row.get(f"access_key_{n}_last_rotated") for n in _active_keys(row)}
        if not keys:
            continue
        old = sorted(k for k, rotated in keys.items() if rotated is None or rotated < cutoff)
        evidence = {"user": row["user"], "last_rotated": {k: _iso(v) for k, v in keys.items()},
                    "max_age_days": KEY_ROTATION_DAYS}
        if old:
            yield Finding.failed(row["arn"], f"User '{row['user']}' has access keys older than "
                                             f"{KEY_ROTATION_DAYS} days: {', '.join(old)}", evidence)
        else:
            yield Finding.passed(row["arn"], f"Access keys of '{row['user']}' were rotated within "
                                             f"{KEY_ROTATION_DAYS} days", evidence)


@check("CS-IAM-010")
def user_direct_policies(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for user in snapshot.get("iam.users"):
        attached, inline = user["attached_policies"], user["inline_policies"]
        error = next((x for x in (attached, inline) if is_error(x)), None)
        if error:
            yield Finding.error(user["arn"], error)
            continue
        evidence = {"user": user["name"], "attached_policies": attached, "inline_policies": inline}
        if attached or inline:
            yield Finding.failed(user["arn"], f"User '{user['name']}' has {len(attached)} attached and "
                                              f"{len(inline)} inline policies", evidence)
        else:
            yield Finding.passed(user["arn"], f"User '{user['name']}' receives permissions only via groups/roles",
                                 evidence)


def _as_list(value: Any) -> list[Any]:
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def grants_full_admin(document: dict[str, Any]) -> bool:
    """True if any statement allows Action '*' on Resource '*' (CIS 1.16 audit condition)."""
    for statement in _as_list(document.get("Statement")):
        if (statement.get("Effect") == "Allow"
                and "*" in _as_list(statement.get("Action"))
                and "*" in _as_list(statement.get("Resource"))):
            return True
    return False


@check("CS-IAM-011")
def full_admin_policies(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for policy in snapshot.get("iam.local_policies"):
        document = policy["document"]
        if is_error(document):
            yield Finding.error(policy["arn"], document)
            continue
        evidence = {"policy": policy["name"], "allows_full_admin": grants_full_admin(document)}
        if evidence["allows_full_admin"]:
            yield Finding.failed(policy["arn"], f"Attached policy '{policy['name']}' grants full '*:*' "
                                                f"administrative privileges", evidence)
        else:
            yield Finding.passed(policy["arn"], f"Attached policy '{policy['name']}' does not grant '*:*'", evidence)
