"""KMS collector (regional). Dataset: kms.keys.

Only customer managed keys are kept, because AWS managed keys are rotated by
AWS and cannot be configured by the account owner. Each record holds the key's
state, spec and origin, plus its rotation status where AWS can report one:
rotation applies only to enabled symmetric keys with AWS-generated key material.
"""

from __future__ import annotations

from typing import Any

import boto3

from cloudsentry.aws.session import CLIENT_CONFIG
from cloudsentry.collectors.base import CollectorContext
from cloudsentry.snapshot import Snapshot, is_error

SERVICE = "kms"
SYMMETRIC_SPEC = "SYMMETRIC_DEFAULT"


def rotation_applicable(meta: dict[str, Any]) -> bool:
    """CIS 3.6 covers customer-created symmetric keys. Disabled, pending-deletion and
    imported-material (EXTERNAL) keys cannot have automatic rotation turned on."""
    return (
        meta.get("KeySpec", meta.get("CustomerMasterKeySpec")) == SYMMETRIC_SPEC
        and meta.get("KeyState") == "Enabled"
        and meta.get("Origin", "AWS_KMS") == "AWS_KMS"
    )


def collect_kms(session: boto3.Session, snapshot: Snapshot, ctx: CollectorContext, region: str) -> None:
    kms = session.client("kms", region_name=region, config=CLIENT_CONFIG)
    keys = ctx.paginate(SERVICE, region, "kms:ListKeys", kms, "list_keys", "Keys")
    if is_error(keys):
        snapshot.put("kms.keys", keys, region)
        return

    records = []
    for key in keys:
        key_id = key["KeyId"]
        meta = ctx.call(SERVICE, region, "kms:DescribeKey",
                        lambda k=key_id: kms.describe_key(KeyId=k)["KeyMetadata"])
        if is_error(meta):
            # Without metadata it is unknown whether the key is customer managed.
            records.append({"KeyId": key_id, "Arn": key.get("KeyArn", key_id), "metadata": meta})
            continue
        if meta.get("KeyManager") != "CUSTOMER":
            continue
        record = {
            "KeyId": key_id,
            "Arn": meta.get("Arn", key.get("KeyArn", key_id)),
            "metadata": {
                "KeyState": meta.get("KeyState"),
                "KeySpec": meta.get("KeySpec", meta.get("CustomerMasterKeySpec")),
                "Origin": meta.get("Origin"),
                "Description": (meta.get("Description") or "")[:256],
            },
            "rotation_enabled": None,
        }
        if rotation_applicable(record["metadata"]):
            record["rotation_enabled"] = ctx.call(
                SERVICE, region, "kms:GetKeyRotationStatus",
                lambda k=key_id: kms.get_key_rotation_status(KeyId=k)["KeyRotationEnabled"],
            )
        records.append(record)
    snapshot.put("kms.keys", records, region)
