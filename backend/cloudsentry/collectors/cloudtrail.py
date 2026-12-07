"""CloudTrail collector (global dataset: cloudtrail.trails).

DescribeTrails with includeShadowTrails returns trails visible in the queried
region, including multi-region trails whose home region is elsewhere. Each
trail's logging status is read from its home region.
"""

from __future__ import annotations

from typing import Any

import boto3

from cloudsentry.aws.session import CLIENT_CONFIG
from cloudsentry.collectors.base import CollectorContext
from cloudsentry.snapshot import GLOBAL, Snapshot, is_error

SERVICE = "cloudtrail"


def collect_cloudtrail(session: boto3.Session, snapshot: Snapshot, ctx: CollectorContext) -> None:
    trails_by_arn: dict[str, dict[str, Any]] = {}
    clients: dict[str, Any] = {}

    def client(region: str) -> Any:
        if region not in clients:
            clients[region] = session.client("cloudtrail", region_name=region, config=CLIENT_CONFIG)
        return clients[region]

    for region in snapshot.regions:
        trails = ctx.call(
            SERVICE, region, "cloudtrail:DescribeTrails",
            lambda r=region: client(r).describe_trails(includeShadowTrails=True)["trailList"],
        )
        if is_error(trails):
            continue
        for trail in trails:
            trails_by_arn.setdefault(trail["TrailARN"], trail)

    if not trails_by_arn and any(e.api_call == "cloudtrail:DescribeTrails" for e in snapshot.errors):
        # No region could be queried, so absence of trails cannot be concluded.
        snapshot.put("cloudtrail.trails", next(e for e in snapshot.errors if e.api_call == "cloudtrail:DescribeTrails"))
        return

    records = []
    for arn, trail in trails_by_arn.items():
        home = trail.get("HomeRegion", snapshot.regions[0])
        status = ctx.call(
            SERVICE, home, "cloudtrail:GetTrailStatus",
            lambda a=arn, h=home: client(h).get_trail_status(Name=a)["IsLogging"],
        )
        records.append(
            {
                "Name": trail.get("Name"),
                "TrailARN": arn,
                "HomeRegion": home,
                "IsMultiRegionTrail": trail.get("IsMultiRegionTrail", False),
                "LogFileValidationEnabled": trail.get("LogFileValidationEnabled", False),
                "KmsKeyId": trail.get("KmsKeyId"),
                "IsLogging": status,
            }
        )
    snapshot.put("cloudtrail.trails", records, GLOBAL)
