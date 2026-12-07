"""Unit tests for every Phase 3 check: at least one PASS and one FAIL case each, plus edge cases."""

from __future__ import annotations

from datetime import datetime, timezone

import pytest

from cloudsentry.rules import Status, registered_checks
from tests.helpers import REGION, access_denied, bucket, security_group, snapshot_with, tcp_rule

CHECKS = registered_checks()


def run(check_id: str, snap, region: str = "global"):
    return list(CHECKS[check_id](snap, region))


def statuses(findings) -> list[Status]:
    return [f.status for f in findings]


# ── IAM ──────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("keys, expected", [(0, Status.PASS), (1, Status.FAIL), (2, Status.FAIL)])
def test_iam_001_root_access_keys(keys, expected):
    snap = snapshot_with({"iam.account_summary": {"AccountAccessKeysPresent": keys}})
    assert statuses(run("CS-IAM-001", snap)) == [expected]


@pytest.mark.parametrize("mfa, expected", [(1, Status.PASS), (0, Status.FAIL)])
def test_iam_002_root_mfa(mfa, expected):
    snap = snapshot_with({"iam.account_summary": {"AccountMFAEnabled": mfa}})
    assert statuses(run("CS-IAM-002", snap)) == [expected]


def _report_row(user: str, password: bool, mfa: bool) -> dict:
    return {"user": user, "arn": f"arn:aws:iam::123456789012:user/{user}", "password_enabled": password,
            "mfa_active": mfa, "user_creation_time": datetime(2024, 1, 1, tzinfo=timezone.utc)}


def test_iam_006_console_users_mfa():
    snap = snapshot_with({"iam.credential_report": [
        {**_report_row("<root_account>", False, False), "arn": "arn:aws:iam::123456789012:root"},
        _report_row("alice", password=True, mfa=True),
        _report_row("bob", password=True, mfa=False),
        _report_row("ci-bot", password=False, mfa=False),  # no console access: out of scope
    ]})
    findings = run("CS-IAM-006", snap)
    assert {f.resource_id.rsplit("/", 1)[-1]: f.status for f in findings} == {
        "alice": Status.PASS, "bob": Status.FAIL,
    }


def test_iam_006_no_console_users_yields_nothing():
    snap = snapshot_with({"iam.credential_report": [_report_row("ci-bot", password=False, mfa=False)]})
    assert run("CS-IAM-006", snap) == []


# ── S3 ───────────────────────────────────────────────────────────────────────
def test_s3_001_account_bpa_all_enabled():
    flags = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)
    snap = snapshot_with({"s3.account_public_access_block": flags})
    assert statuses(run("CS-S3-001", snap)) == [Status.PASS]


def test_s3_001_account_bpa_not_configured_fails():
    snap = snapshot_with({"s3.account_public_access_block": None})
    [finding] = run("CS-S3-001", snap)
    assert finding.status is Status.FAIL
    assert finding.evidence["configured"] is False


def test_s3_002_bucket_bpa_partial_fails():
    pab = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": False,
           "RestrictPublicBuckets": True}
    snap = snapshot_with({"s3.account_public_access_block": None, "s3.buckets": [bucket("ok"), bucket("weak", public_access_block=pab)]})
    assert statuses(run("CS-S3-002", snap)) == [Status.PASS, Status.FAIL]


def test_s3_003_public_acl():
    public = [{"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AllUsers"},
               "Permission": "READ"}]
    snap = snapshot_with({"s3.account_public_access_block": None, "s3.buckets": [bucket("private"), bucket("public", acl_grants=public)]})
    findings = run("CS-S3-003", snap)
    assert statuses(findings) == [Status.PASS, Status.FAIL]
    assert findings[1].evidence["public_grants"] == [{"grantee": "AllUsers", "permission": "READ"}]


def test_s3_003_authenticated_users_is_public():
    grants = [{"Grantee": {"Type": "Group", "URI": "http://acs.amazonaws.com/groups/global/AuthenticatedUsers"},
               "Permission": "WRITE"}]
    snap = snapshot_with({"s3.account_public_access_block": None, "s3.buckets": [bucket(acl_grants=grants)]})
    assert statuses(run("CS-S3-003", snap)) == [Status.FAIL]


def test_s3_003_access_denied_is_error_not_pass():
    snap = snapshot_with({"s3.account_public_access_block": None, "s3.buckets": [bucket(acl_grants=access_denied())]})
    [finding] = run("CS-S3-003", snap)
    assert finding.status is Status.ERROR
    assert finding.evidence["error_code"] == "AccessDenied"


def test_s3_004_public_policy():
    snap = snapshot_with({"s3.account_public_access_block": None, "s3.buckets": [bucket("a"), bucket("b", policy_is_public=True)]})
    assert statuses(run("CS-S3-004", snap)) == [Status.PASS, Status.FAIL]


def _deny_http(value="false", operator="Bool", key="aws:SecureTransport", principal="*", action="s3:*"):
    return {"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyHTTP", "Effect": "Deny", "Principal": principal, "Action": action,
        "Resource": ["arn:aws:s3:::b", "arn:aws:s3:::b/*"], "Condition": {operator: {key: value}},
    }]}


@pytest.mark.parametrize("policy, expected", [
    (None, Status.FAIL),
    (_deny_http(), Status.PASS),
    (_deny_http(value=False), Status.PASS),
    (_deny_http(value=["false"]), Status.PASS),
    (_deny_http(key="AWS:SECURETRANSPORT"), Status.PASS),
    (_deny_http(operator="BoolIfExists"), Status.PASS),
    (_deny_http(principal={"AWS": "*"}), Status.PASS),
    (_deny_http(value="true"), Status.FAIL),
    (_deny_http(principal={"AWS": "arn:aws:iam::123456789012:root"}), Status.FAIL),
    (_deny_http(action="s3:GetObject"), Status.FAIL),
])
def test_s3_005_deny_http(policy, expected):
    snap = snapshot_with({"s3.account_public_access_block": None, "s3.buckets": [bucket("b", policy=policy)]})
    assert statuses(run("CS-S3-005", snap)) == [expected]


# ── EBS ──────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("enabled, expected", [(True, Status.PASS), (False, Status.FAIL)])
def test_ebs_001_default_encryption(enabled, expected):
    snap = snapshot_with({("ec2.ebs_encryption_by_default", REGION): enabled})
    assert statuses(run("CS-EBS-001", snap, REGION)) == [expected]


# ── Network ──────────────────────────────────────────────────────────────────
def _sg_snap(*groups):
    return snapshot_with({("ec2.security_groups", REGION): list(groups)})


@pytest.mark.parametrize("rule, expected", [
    (tcp_rule(22, 22), Status.FAIL),
    (tcp_rule(3389, 3389), Status.FAIL),
    (tcp_rule(20, 25), Status.FAIL),                    # range covering 22
    (tcp_rule(0, 65535), Status.FAIL),
    ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}, Status.FAIL),
    ({"IpProtocol": "6", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, Status.FAIL),
    (tcp_rule(22, 22, cidr="203.0.113.10/32"), Status.PASS),  # restricted source
    (tcp_rule(443, 443), Status.PASS),
    ({"IpProtocol": "udp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}, Status.PASS),
    (tcp_rule(22, 22, cidr=None, cidr6="::/0"), Status.PASS),  # IPv6 is CS-NET-002
])
def test_net_001_admin_ports_ipv4(rule, expected):
    assert statuses(run("CS-NET-001", _sg_snap(security_group(ingress=[rule])), REGION)) == [expected]


def test_net_001_evidence_lists_exposed_ports():
    [finding] = run("CS-NET-001", _sg_snap(security_group(ingress=[tcp_rule(0, 65535)])), REGION)
    assert finding.evidence["offending_rules"][0]["exposed_ports"] == [22, 3389]


@pytest.mark.parametrize("rule, expected", [
    (tcp_rule(22, 22, cidr=None, cidr6="::/0"), Status.FAIL),
    (tcp_rule(22, 22), Status.PASS),
])
def test_net_002_admin_ports_ipv6(rule, expected):
    assert statuses(run("CS-NET-002", _sg_snap(security_group(ingress=[rule])), REGION)) == [expected]


@pytest.mark.parametrize("rule, expected", [
    ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}], "Ipv6Ranges": []}, Status.FAIL),
    ({"IpProtocol": "-1", "IpRanges": [], "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}, Status.FAIL),
    (tcp_rule(0, 65535), Status.FAIL),
    (tcp_rule(0, 1024), Status.PASS),
    ({"IpProtocol": "-1", "IpRanges": [{"CidrIp": "10.0.0.0/8"}], "Ipv6Ranges": []}, Status.PASS),
])
def test_net_005_all_traffic(rule, expected):
    assert statuses(run("CS-NET-005", _sg_snap(security_group(ingress=[rule])), REGION)) == [expected]


@pytest.mark.parametrize("rule, expected", [
    (tcp_rule(3306, 3306), Status.FAIL),
    (tcp_rule(5432, 5432, cidr=None, cidr6="::/0"), Status.FAIL),
    (tcp_rule(27017, 27017), Status.FAIL),
    (tcp_rule(3306, 3306, cidr="10.0.0.0/16"), Status.PASS),
    (tcp_rule(80, 443), Status.PASS),
])
def test_net_006_database_ports(rule, expected):
    assert statuses(run("CS-NET-006", _sg_snap(security_group(ingress=[rule])), REGION)) == [expected]


def test_net_004_default_sg():
    allow_all_egress = [{"IpProtocol": "-1", "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    snap = _sg_snap(
        security_group("sg-default-a", "default", egress=allow_all_egress),
        security_group("sg-default-b", "default"),
        security_group("sg-web", "web", ingress=[tcp_rule(443, 443)]),  # not a default group: ignored
    )
    findings = run("CS-NET-004", snap, REGION)
    assert [(f.evidence["group_id"], f.status) for f in findings] == [
        ("sg-default-a", Status.FAIL), ("sg-default-b", Status.PASS),
    ]
