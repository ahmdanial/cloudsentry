"""Collectors: read-only AWS API calls that build the configuration snapshot."""

from __future__ import annotations

from typing import Callable

import boto3

from cloudsentry.collectors.base import CollectorContext
from cloudsentry.collectors.cloudtrail import collect_cloudtrail
from cloudsentry.collectors.ec2 import collect_ec2
from cloudsentry.collectors.iam import collect_iam
from cloudsentry.collectors.kms import collect_kms
from cloudsentry.collectors.rds import collect_rds
from cloudsentry.collectors.s3 import collect_s3
from cloudsentry.snapshot import Snapshot

ProgressCallback = Callable[[int, int, str], None]


def collect_all(
    session: boto3.Session, account_id: str, regions: list[str], progress: ProgressCallback | None = None
) -> Snapshot:
    """Collect every dataset the checks need. Never raises for AWS API errors;
    those are recorded on the snapshot."""
    snapshot = Snapshot(account_id=account_id, regions=list(regions))
    ctx = CollectorContext(snapshot)

    steps: list[tuple[str, Callable[[], None]]] = [
        ("IAM", lambda: collect_iam(session, snapshot, ctx)),
        ("S3", lambda: collect_s3(session, snapshot, ctx, control_region=regions[0])),
        ("CloudTrail", lambda: collect_cloudtrail(session, snapshot, ctx)),
    ]
    for region in regions:
        steps.append((f"EC2/VPC {region}", lambda r=region: collect_ec2(session, snapshot, ctx, r)))
        steps.append((f"RDS {region}", lambda r=region: collect_rds(session, snapshot, ctx, r)))
        steps.append((f"KMS {region}", lambda r=region: collect_kms(session, snapshot, ctx, r)))

    for index, (label, step) in enumerate(steps):
        if progress:
            progress(index, len(steps), f"Collecting {label}")
        step()
    if progress:
        progress(len(steps), len(steps), "Collection complete")
    return snapshot
