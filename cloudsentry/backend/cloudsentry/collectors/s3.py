"""S3 collector (global datasets, per-bucket calls made in each bucket's home region).

Datasets:
- s3.account_public_access_block  dict of the four BPA flags, or None if not configured
- s3.buckets                      list of bucket records; each attribute is either the
                                  collected value or a CollectionError for that bucket
"""

from __future__ import annotations

import json
from typing import Any

import boto3

from cloudsentry.aws.session import CLIENT_CONFIG
from cloudsentry.collectors.base import CollectorContext
from cloudsentry.snapshot import GLOBAL, Snapshot, is_error

SERVICE = "s3"
_NO_PAB = ("NoSuchPublicAccessBlockConfiguration",)
_NO_POLICY = ("NoSuchBucketPolicy",)


def _bucket_region(location_constraint: str | None) -> str:
    # GetBucketLocation returns None for us-east-1 and the legacy value 'EU' for eu-west-1.
    if not location_constraint:
        return "us-east-1"
    if location_constraint == "EU":
        return "eu-west-1"
    return location_constraint


def _collect_bucket(name: str, client: Any, region: str, ctx: CollectorContext) -> dict[str, Any]:
    def call(api: str, fn, **kwargs):
        return ctx.call(SERVICE, region, f"s3:{api}", fn, **kwargs)

    policy_text = call("GetBucketPolicy", lambda: client.get_bucket_policy(Bucket=name)["Policy"],
                       absent_codes=_NO_POLICY)
    if isinstance(policy_text, str):
        try:
            policy: Any = json.loads(policy_text)
        except json.JSONDecodeError:
            policy = ctx.fail(SERVICE, region, "s3:GetBucketPolicy", "InvalidJSON", "Bucket policy is not valid JSON")
    else:
        policy = policy_text  # None (no policy) or CollectionError

    versioning = call("GetBucketVersioning", lambda: client.get_bucket_versioning(Bucket=name))
    if not is_error(versioning):
        versioning = {"Status": versioning.get("Status"), "MFADelete": versioning.get("MFADelete")}

    return {
        "name": name,
        "arn": f"arn:aws:s3:::{name}",
        "region": region,
        "public_access_block": call(
            "GetPublicAccessBlock",
            lambda: client.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"],
            absent_codes=_NO_PAB,
        ),
        "acl_grants": call("GetBucketAcl", lambda: client.get_bucket_acl(Bucket=name)["Grants"]),
        "policy_is_public": call(
            "GetBucketPolicyStatus",
            lambda: client.get_bucket_policy_status(Bucket=name)["PolicyStatus"]["IsPublic"],
            absent_codes=_NO_POLICY,
            absent_value=False,
        ),
        "policy": policy,
        "versioning": versioning,
        "logging": call(
            "GetBucketLogging", lambda: client.get_bucket_logging(Bucket=name).get("LoggingEnabled")
        ),
    }


def collect_s3(session: boto3.Session, snapshot: Snapshot, ctx: CollectorContext, control_region: str) -> None:
    s3control = session.client("s3control", region_name=control_region, config=CLIENT_CONFIG)
    snapshot.put(
        "s3.account_public_access_block",
        ctx.call(
            SERVICE, GLOBAL, "s3control:GetPublicAccessBlock",
            lambda: s3control.get_public_access_block(AccountId=snapshot.account_id)["PublicAccessBlockConfiguration"],
            absent_codes=_NO_PAB,
        ),
    )

    s3 = session.client("s3", region_name="us-east-1", config=CLIENT_CONFIG)
    buckets = ctx.call(SERVICE, GLOBAL, "s3:ListBuckets", lambda: s3.list_buckets()["Buckets"])
    if is_error(buckets):
        snapshot.put("s3.buckets", buckets)
        return

    clients: dict[str, Any] = {}
    records = []
    for bucket in buckets:
        name = bucket["Name"]
        location = ctx.call(
            SERVICE, GLOBAL, "s3:GetBucketLocation",
            lambda n=name: s3.get_bucket_location(Bucket=n).get("LocationConstraint"),
        )
        if is_error(location):
            # Without the region no further calls are reliable; mark every attribute unavailable.
            records.append({
                "name": name, "arn": f"arn:aws:s3:::{name}", "region": GLOBAL,
                **{k: location for k in ("public_access_block", "acl_grants", "policy_is_public",
                                         "policy", "versioning", "logging")},
            })
            continue
        region = _bucket_region(location)
        if region not in clients:
            clients[region] = session.client("s3", region_name=region, config=CLIENT_CONFIG)
        records.append(_collect_bucket(name, clients[region], region, ctx))
    snapshot.put("s3.buckets", records)
