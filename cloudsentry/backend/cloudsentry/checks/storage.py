"""Block storage and database storage checks (EBS, RDS)."""

from __future__ import annotations

from typing import Iterable

from cloudsentry.rules import Finding, check
from cloudsentry.snapshot import Snapshot


@check("CS-EBS-001")
def ebs_default_encryption(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    enabled = snapshot.get("ec2.ebs_encryption_by_default", region)
    resource = f"{snapshot.account_id}/{region}"
    evidence = {"EbsEncryptionByDefault": enabled}
    if enabled:
        yield Finding.passed(resource, f"EBS default encryption is enabled in {region}", evidence)
    else:
        yield Finding.failed(resource, f"EBS default encryption is disabled in {region}", evidence)


def _rds_instances(snapshot: Snapshot, region: str):
    for db in snapshot.get("rds.db_instances", region):
        arn = db.get("DBInstanceArn") or f"arn:aws:rds:{region}:{snapshot.account_id}:db:{db['DBInstanceIdentifier']}"
        yield db, arn


@check("CS-RDS-001")
def rds_public_access(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for db, arn in _rds_instances(snapshot, region):
        evidence = {"db_instance": db["DBInstanceIdentifier"], "engine": db.get("Engine"),
                    "PubliclyAccessible": db["PubliclyAccessible"]}
        if db["PubliclyAccessible"]:
            yield Finding.failed(arn, f"RDS instance '{db['DBInstanceIdentifier']}' is publicly accessible", evidence)
        else:
            yield Finding.passed(arn, f"RDS instance '{db['DBInstanceIdentifier']}' is not publicly accessible",
                                 evidence)


@check("CS-RDS-002")
def rds_encryption(snapshot: Snapshot, region: str) -> Iterable[Finding]:
    for db, arn in _rds_instances(snapshot, region):
        evidence = {"db_instance": db["DBInstanceIdentifier"], "StorageEncrypted": db["StorageEncrypted"]}
        if db["StorageEncrypted"]:
            yield Finding.passed(arn, f"RDS instance '{db['DBInstanceIdentifier']}' storage is encrypted", evidence)
        else:
            yield Finding.failed(arn, f"RDS instance '{db['DBInstanceIdentifier']}' storage is not encrypted",
                                 evidence)
