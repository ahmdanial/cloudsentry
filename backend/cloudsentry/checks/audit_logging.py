"""Foundational logging checks (CloudTrail)."""

from __future__ import annotations

from typing import Iterable

from cloudsentry.rules import Finding, check
from cloudsentry.snapshot import Snapshot, is_error


@check("CS-LOG-001")
def multi_region_trail(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    trails = snapshot.get("cloudtrail.trails")
    summary = [{"trail": t["Name"], "multi_region": t["IsMultiRegionTrail"],
                "is_logging": None if is_error(t["IsLogging"]) else t["IsLogging"]} for t in trails]
    evidence = {"trails": summary}
    if any(t["IsMultiRegionTrail"] and t["IsLogging"] is True for t in trails):
        yield Finding.passed(snapshot.account_id, "An active multi-region CloudTrail trail exists", evidence)
        return
    unknown = next((t["IsLogging"] for t in trails if t["IsMultiRegionTrail"] and is_error(t["IsLogging"])), None)
    if unknown:
        # A multi-region trail exists but its status could not be read: do not guess.
        yield Finding.error(snapshot.account_id, unknown)
    else:
        yield Finding.failed(snapshot.account_id, "No active multi-region CloudTrail trail exists", evidence)


@check("CS-LOG-002")
def log_file_validation(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for trail in snapshot.get("cloudtrail.trails"):
        evidence = {"trail": trail["Name"], "home_region": trail["HomeRegion"],
                    "LogFileValidationEnabled": trail["LogFileValidationEnabled"]}
        if trail["LogFileValidationEnabled"]:
            yield Finding.passed(trail["TrailARN"], f"Trail '{trail['Name']}' has log file validation enabled",
                                 evidence)
        else:
            yield Finding.failed(trail["TrailARN"], f"Trail '{trail['Name']}' has log file validation disabled",
                                 evidence)


@check("CS-LOG-004")
def trail_kms_encryption(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for trail in snapshot.get("cloudtrail.trails"):
        key = trail.get("KmsKeyId")
        evidence = {"trail": trail["Name"], "home_region": trail["HomeRegion"], "KmsKeyId": key}
        if key:
            yield Finding.passed(trail["TrailARN"], f"Trail '{trail['Name']}' logs are encrypted with a KMS key",
                                 evidence)
        else:
            yield Finding.failed(trail["TrailARN"], f"Trail '{trail['Name']}' logs are not encrypted with a KMS key "
                                                    "(SSE-S3 only)", evidence)
