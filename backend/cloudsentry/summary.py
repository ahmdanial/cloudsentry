"""Scan summary shared by the dashboard API and the report generator."""

from __future__ import annotations

from collections import Counter, defaultdict
from typing import Iterable

from sqlalchemy.orm import Session

from cloudsentry.catalogue import CATEGORIES, SEVERITIES, Catalogue
from cloudsentry.db.models import CheckResultRecord, RiskAcceptance, Scan
from cloudsentry.rules import Status
from cloudsentry.scoring import posture_score


_DENIED_CODES = {"AccessDenied", "AccessDeniedException", "UnauthorizedOperation", "Client.UnauthorizedOperation",
                 "AuthorizationError", "UnauthorizedAccess"}
_CREDENTIAL_CODES = {"ExpiredToken", "ExpiredTokenException", "InvalidClientTokenId", "UnrecognizedClientException",
                     "UnrecognizedClient", "SignatureDoesNotMatch", "TokenRefreshRequired", "SSOTokenLoadError",
                     "UnauthorizedSSOTokenError", "NoCredentialsError", "AuthFailure"}
_NETWORK_CODES = {"EndpointConnectionError", "ConnectTimeoutError", "ReadTimeoutError", "ConnectionClosedError"}


def classify_scan_error(error_code: str, message: str) -> dict[str, str]:
    """Explain a failed API call. The fix differs by cause: no IAM policy can override an
    SCP's explicit deny, so reporting every denial as a missing permission would mislead."""
    text = message.lower()
    if "service control policy" in text:
        return {"cause": "Blocked by organization policy (SCP)",
                "guidance": "An AWS Organizations service control policy explicitly denies this call. Adding IAM "
                            "permissions cannot fix it. Ask the organization administrator to allow it, or scan an "
                            "account or region the policy permits."}
    if "permissions boundary" in text:
        return {"cause": "Blocked by permissions boundary",
                "guidance": "A permissions boundary on the scanning identity denies this call. Ask an administrator "
                            "to include this read action in the boundary."}
    if "resource control policy" in text or "resource-based policy" in text:
        return {"cause": "Blocked by resource policy",
                "guidance": "A policy on the resource or organization denies this call. Review that policy."}
    if error_code == "OptInRequired" or "not enabled" in text or "not subscribed" in text:
        return {"cause": "Region or service not enabled",
                "guidance": "Enable the region or service for this account, or remove the region from the scan."}
    if error_code in _CREDENTIAL_CODES:
        return {"cause": "Credentials invalid or region disabled",
                "guidance": "Refresh the profile's credentials (for SSO: aws sso login). If only one region is "
                            "affected, that region is probably not enabled for the account."}
    if error_code in _DENIED_CODES:
        return {"cause": "Missing read permission",
                "guidance": "Attach the AWS managed policies SecurityAudit and ViewOnlyAccess to the scanning identity."}
    if error_code in _NETWORK_CODES:
        return {"cause": "Network error", "guidance": "Check network access to AWS, then scan again."}
    return {"cause": "AWS API error", "guidance": "Review the error message and scan again."}


def accepted_keys(db: Session, account_id: int) -> set[tuple[str, str]]:
    rows = db.query(RiskAcceptance).filter(RiskAcceptance.account_id == account_id).all()
    return {(r.check_id, r.resource_id) for r in rows if r.active()}


def scan_results(db: Session, scan_id: int) -> list[CheckResultRecord]:
    return db.query(CheckResultRecord).filter(CheckResultRecord.scan_id == scan_id).order_by(CheckResultRecord.id).all()


def build_summary(
    scan: Scan, rows: Iterable[CheckResultRecord], catalogue: Catalogue, accepted: set[tuple[str, str]]
) -> dict:
    rows = list(rows)

    def severity(row: CheckResultRecord) -> str:
        return row.severity or catalogue.checks[row.check_id].severity

    fails = [r for r in rows if r.status == Status.FAIL.value]
    open_fails = [r for r in fails if (r.check_id, r.resource_id) not in accepted]
    by_category: dict[str, Counter] = defaultdict(Counter)
    for r in rows:
        meta = catalogue.checks.get(r.check_id)
        by_category[meta.category if meta else "Unknown"][r.status] += 1

    adjusted = posture_score(
        (Status(r.status), severity(r)) for r in rows
        if not (r.status == Status.FAIL.value and (r.check_id, r.resource_id) in accepted)
    )
    return {
        "scan_id": scan.id,
        "posture_score": scan.posture_score,
        "adjusted_posture_score": adjusted,
        "accepted_findings": len(fails) - len(open_fails),
        "open_findings_by_severity": {s: sum(1 for r in open_fails if severity(r) == s) for s in SEVERITIES},
        "by_category": {
            cat: {s.value: by_category[cat][s.value] for s in Status}
            for cat in CATEGORIES if cat in by_category
        },
        "counts": {"PASS": scan.count_pass, "FAIL": scan.count_fail, "ERROR": scan.count_error,
                   "NOT_APPLICABLE": scan.count_na},
    }
