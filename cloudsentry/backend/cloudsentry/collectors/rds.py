"""RDS collector (regional). Dataset: rds.db_instances."""

from __future__ import annotations

import boto3

from cloudsentry.aws.session import CLIENT_CONFIG
from cloudsentry.collectors.base import CollectorContext
from cloudsentry.snapshot import Snapshot, is_error

SERVICE = "rds"


def collect_rds(session: boto3.Session, snapshot: Snapshot, ctx: CollectorContext, region: str) -> None:
    rds = session.client("rds", region_name=region, config=CLIENT_CONFIG)
    instances = ctx.paginate(SERVICE, region, "rds:DescribeDBInstances", rds, "describe_db_instances", "DBInstances")
    if not is_error(instances):
        instances = [
            {
                "DBInstanceIdentifier": i["DBInstanceIdentifier"],
                "DBInstanceArn": i.get("DBInstanceArn"),
                "Engine": i.get("Engine"),
                "PubliclyAccessible": i.get("PubliclyAccessible", False),
                "StorageEncrypted": i.get("StorageEncrypted", False),
            }
            for i in instances
        ]
    snapshot.put("rds.db_instances", instances, region)
