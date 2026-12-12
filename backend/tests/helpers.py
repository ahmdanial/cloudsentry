"""Snapshot builders and report checks for tests."""

from __future__ import annotations

import html
import re
from typing import Any

from cloudsentry.snapshot import GLOBAL, CollectionError, Snapshot

ACCOUNT = "123456789012"
REGION = "ap-southeast-1"


def snapshot_with(datasets: dict[tuple[str, str] | str, Any], regions: list[str] | None = None) -> Snapshot:
    snap = Snapshot(account_id=ACCOUNT, regions=regions or [REGION])
    for key, value in datasets.items():
        dataset, region = (key, GLOBAL) if isinstance(key, str) else key
        snap.put(dataset, value, region)
    return snap


def access_denied(api_call: str = "s3:GetBucketAcl", region: str = REGION) -> CollectionError:
    return CollectionError("s3", region, api_call, "AccessDenied", "Access Denied")


def bucket(name: str = "data-bucket", **overrides: Any) -> dict[str, Any]:
    record = {
        "name": name,
        "arn": f"arn:aws:s3:::{name}",
        "region": REGION,
        "public_access_block": {
            "BlockPublicAcls": True, "IgnorePublicAcls": True,
            "BlockPublicPolicy": True, "RestrictPublicBuckets": True,
        },
        "acl_grants": [{"Grantee": {"Type": "CanonicalUser", "ID": "owner"}, "Permission": "FULL_CONTROL"}],
        "policy_is_public": False,
        "policy": None,
        "versioning": {"Status": "Enabled", "MFADelete": None},
        "logging": None,
    }
    record.update(overrides)
    return record


def security_group(group_id: str = "sg-1", name: str = "web", ingress: list | None = None,
                   egress: list | None = None) -> dict[str, Any]:
    return {
        "GroupId": group_id, "GroupName": name, "VpcId": "vpc-1",
        "IpPermissions": ingress or [], "IpPermissionsEgress": egress or [],
    }


def tcp_rule(from_port: int, to_port: int, cidr: str | None = "0.0.0.0/0", cidr6: str | None = None) -> dict:
    return {
        "IpProtocol": "tcp", "FromPort": from_port, "ToPort": to_port,
        "IpRanges": [{"CidrIp": cidr}] if cidr else [],
        "Ipv6Ranges": [{"CidrIpv6": cidr6}] if cidr6 else [],
    }


def reconcile_report(report_html: str, results: list[dict[str, Any]], counts: dict[str, int]) -> list[str]:
    """Report correctness: everything in the database must appear in the report, and counts must agree."""
    problems = []
    fails = [r for r in results if r["status"] == "FAIL"]
    shown = len(re.findall(r'class="finding[ "]', report_html))
    if shown != len(fails):
        problems.append(f"report shows {shown} findings, database has {len(fails)} failed results")
    for r in fails:
        if r["check_id"] not in report_html or html.escape(str(r["resource_id"])) not in report_html:
            problems.append(f"{r['check_id']} result #{r['id']} is missing from the report")
    for label, key in (("passed", "PASS"), ("failed", "FAIL")):
        if f"<b>{counts[key]}</b> {label}" not in report_html:
            problems.append(f"report summary does not state {counts[key]} {label}")
    return problems
