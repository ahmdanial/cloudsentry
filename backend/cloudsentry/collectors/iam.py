"""IAM collector (global).

Datasets:
- iam.account_summary      dict (GetAccountSummary SummaryMap)
- iam.password_policy      dict, or None when no policy is set
- iam.credential_report    list of parsed credential report rows
- iam.users                list of users with directly attached / inline policy names
- iam.local_policies       attached customer-managed policies with their default document
"""

from __future__ import annotations

import csv
import io
import json
import time
from datetime import datetime
from typing import Any
from urllib.parse import unquote

import boto3

from cloudsentry.aws.session import CLIENT_CONFIG
from cloudsentry.collectors.base import CollectorContext
from cloudsentry.snapshot import GLOBAL, Snapshot, is_error

SERVICE = "iam"
REPORT_POLL_ATTEMPTS = 15
REPORT_POLL_SECONDS = 2.0

# Only the columns checks use are kept (evidence minimisation, SR-06).
_REPORT_BOOL_FIELDS = ("password_enabled", "mfa_active", "access_key_1_active", "access_key_2_active")
_REPORT_DATE_FIELDS = (
    "user_creation_time",
    "password_last_used",
    "password_last_changed",
    "access_key_1_last_rotated",
    "access_key_1_last_used_date",
    "access_key_2_last_rotated",
    "access_key_2_last_used_date",
)


def _parse_date(value: str) -> datetime | None:
    try:
        return datetime.fromisoformat(value)
    except (TypeError, ValueError):
        return None  # 'N/A', 'no_information', 'not_supported'


def parse_credential_report(content: bytes) -> list[dict[str, Any]]:
    rows = []
    for raw in csv.DictReader(io.StringIO(content.decode("utf-8"))):
        row: dict[str, Any] = {"user": raw["user"], "arn": raw["arn"]}
        for name in _REPORT_BOOL_FIELDS:
            row[name] = raw.get(name, "").lower() == "true"
        for name in _REPORT_DATE_FIELDS:
            row[name] = _parse_date(raw.get(name, ""))
        rows.append(row)
    return rows


def _policy_document(document: Any) -> dict[str, Any]:
    # boto3 normally returns a decoded dict; handle the URL-encoded string form defensively.
    if isinstance(document, str):
        return json.loads(unquote(document))
    return document


def _collect_credential_report(iam: Any, ctx: CollectorContext) -> Any:
    for _ in range(REPORT_POLL_ATTEMPTS):
        state = ctx.call(
            SERVICE, GLOBAL, "iam:GenerateCredentialReport", lambda: iam.generate_credential_report()["State"]
        )
        if is_error(state):
            return state
        if state == "COMPLETE":
            break
        time.sleep(REPORT_POLL_SECONDS)
    else:
        return ctx.fail(SERVICE, GLOBAL, "iam:GenerateCredentialReport", "Timeout", "Credential report not ready")

    content = ctx.call(SERVICE, GLOBAL, "iam:GetCredentialReport", lambda: iam.get_credential_report()["Content"])
    if is_error(content):
        return content
    return parse_credential_report(content)


def _collect_users(iam: Any, ctx: CollectorContext) -> Any:
    users = ctx.paginate(SERVICE, GLOBAL, "iam:ListUsers", iam, "list_users", "Users")
    if is_error(users):
        return users
    result = []
    for user in users:
        name = user["UserName"]
        attached = ctx.paginate(
            SERVICE, GLOBAL, "iam:ListAttachedUserPolicies", iam, "list_attached_user_policies",
            "AttachedPolicies", UserName=name,
        )
        inline = ctx.paginate(
            SERVICE, GLOBAL, "iam:ListUserPolicies", iam, "list_user_policies", "PolicyNames", UserName=name
        )
        result.append(
            {
                "name": name,
                "arn": user["Arn"],
                "attached_policies": attached if is_error(attached) else [p["PolicyArn"] for p in attached],
                "inline_policies": inline,
            }
        )
    return result


def _collect_local_policies(iam: Any, ctx: CollectorContext) -> Any:
    policies = ctx.paginate(
        SERVICE, GLOBAL, "iam:ListPolicies", iam, "list_policies", "Policies", Scope="Local", OnlyAttached=True
    )
    if is_error(policies):
        return policies
    result = []
    for policy in policies:
        document = ctx.call(
            SERVICE, GLOBAL, "iam:GetPolicyVersion",
            lambda p=policy: _policy_document(
                iam.get_policy_version(PolicyArn=p["Arn"], VersionId=p["DefaultVersionId"])["PolicyVersion"]["Document"]
            ),
        )
        result.append({"name": policy["PolicyName"], "arn": policy["Arn"], "document": document})
    return result


def collect_iam(session: boto3.Session, snapshot: Snapshot, ctx: CollectorContext) -> None:
    iam = session.client("iam", config=CLIENT_CONFIG)
    snapshot.put(
        "iam.account_summary",
        ctx.call(SERVICE, GLOBAL, "iam:GetAccountSummary", lambda: iam.get_account_summary()["SummaryMap"]),
    )
    snapshot.put(
        "iam.password_policy",
        ctx.call(
            SERVICE, GLOBAL, "iam:GetAccountPasswordPolicy",
            lambda: iam.get_account_password_policy()["PasswordPolicy"],
            absent_codes=("NoSuchEntity",),
        ),
    )
    snapshot.put("iam.credential_report", _collect_credential_report(iam, ctx))
    snapshot.put("iam.users", _collect_users(iam, ctx))
    snapshot.put("iam.local_policies", _collect_local_policies(iam, ctx))
