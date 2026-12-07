"""Contextual severity adjustment (Phase 5).

Catalogue severities describe a weakness in isolation. A few documented rules
adjust the severity of a FAIL using other results from the same scan. Every
adjustment records ``severity_reason`` so the final severity stays traceable
(docs/02-check-catalogue.md §2).

Rules:
  R1  CS-S3-003 public ACL that IgnorePublicAcls currently neutralises      → Low
  R2  CS-S3-004 public policy that RestrictPublicBuckets currently neutralises → Low
  R3  CS-S3-002 bucket BPA off on a bucket that is effectively public       → Critical
"""

from __future__ import annotations

from cloudsentry.engine import CheckResult
from cloudsentry.rules import Status

NEUTRALISED_SEVERITY = "Low"


def _failed(results: list[CheckResult], check_id: str) -> dict[str, CheckResult]:
    return {r.resource_id: r for r in results if r.check_id == check_id and r.status is Status.FAIL}


def apply_context(results: list[CheckResult]) -> list[CheckResult]:
    public_acl = _failed(results, "CS-S3-003")
    public_policy = _failed(results, "CS-S3-004")

    for r in public_acl.values():
        if r.evidence.get("ignore_public_acls_in_force") is True:
            r.severity = NEUTRALISED_SEVERITY
            r.severity_reason = ("R1: public ACL grants are currently ignored because IgnorePublicAcls is in "
                                 "force; remove them so a future Block Public Access change cannot expose data")
    for r in public_policy.values():
        if r.evidence.get("restrict_public_buckets_in_force") is True:
            r.severity = NEUTRALISED_SEVERITY
            r.severity_reason = ("R2: public policy access is currently restricted because RestrictPublicBuckets "
                                 "is in force; remove the public statements")

    effectively_public = {
        arn for group in (public_acl, public_policy) for arn, r in group.items()
        if r.severity != NEUTRALISED_SEVERITY
    }
    for r in _failed(results, "CS-S3-002").values():
        if r.resource_id in effectively_public:
            r.severity = "Critical"
            r.severity_reason = "R3: the bucket is publicly accessible and bucket-level Block Public Access is off"
    return results
