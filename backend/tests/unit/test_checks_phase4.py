"""Unit tests for the 16 checks completed in Phase 4.

Each check has at least one PASS and one FAIL case, plus the boundary and
error cases that decide whether the detection rule is correct. Age-based
checks use a fixed reference time so results are reproducible.
"""

from __future__ import annotations

from datetime import datetime, timedelta, timezone

import pytest

from cloudsentry.rules import Status, registered_checks
from cloudsentry.snapshot import DatasetUnavailable
from tests.helpers import ACCOUNT, REGION, access_denied, bucket, snapshot_with

CHECKS = registered_checks()
NOW = datetime(2026, 11, 1, tzinfo=timezone.utc)


def run(check_id: str, snap, region: str = "global"):
    return list(CHECKS[check_id](snap, region))


def statuses(findings) -> list[Status]:
    return [f.status for f in findings]


def at_now(snap):
    snap.collected_at = NOW
    return snap


def days_ago(n: int) -> datetime:
    return NOW - timedelta(days=n)


def report_row(user: str, **fields) -> dict:
    row = {
        "user": user, "arn": f"arn:aws:iam::{ACCOUNT}:user/{user}",
        "password_enabled": False, "mfa_active": False,
        "access_key_1_active": False, "access_key_2_active": False,
        "user_creation_time": days_ago(400), "password_last_used": None, "password_last_changed": None,
        "access_key_1_last_rotated": None, "access_key_1_last_used_date": None,
        "access_key_2_last_rotated": None, "access_key_2_last_used_date": None,
    }
    row.update(fields)
    return row


def root_row(**fields) -> dict:
    return {**report_row("<root_account>", **fields), "arn": f"arn:aws:iam::{ACCOUNT}:root"}


def by_user(findings) -> dict[str, Status]:
    return {f.resource_id.rsplit("/", 1)[-1]: f.status for f in findings}


# ── IAM ──────────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("last_used, expected", [
    (None, Status.PASS),           # never used
    (days_ago(91), Status.PASS),   # outside the 90-day window
    (days_ago(89), Status.FAIL),
    (days_ago(0), Status.FAIL),
])
def test_iam_003_root_recent_password_use(last_used, expected):
    snap = at_now(snapshot_with({"iam.credential_report": [root_row(password_last_used=last_used)]}))
    assert statuses(run("CS-IAM-003", snap)) == [expected]


def test_iam_003_root_access_key_use_counts():
    snap = at_now(snapshot_with({"iam.credential_report": [root_row(access_key_2_last_used_date=days_ago(3))]}))
    [finding] = run("CS-IAM-003", snap)
    assert finding.status is Status.FAIL
    assert finding.evidence["access_key_2_last_used_date"] == days_ago(3).isoformat()


def test_iam_003_no_root_row_yields_nothing():
    snap = at_now(snapshot_with({"iam.credential_report": [report_row("alice")]}))
    assert run("CS-IAM-003", snap) == []


@pytest.mark.parametrize("policy, expected", [
    (None, Status.FAIL),                                  # no policy configured
    ({"MinimumPasswordLength": 8}, Status.FAIL),
    ({"MinimumPasswordLength": 13}, Status.FAIL),
    ({"MinimumPasswordLength": 14}, Status.PASS),         # boundary
    ({"MinimumPasswordLength": 32}, Status.PASS),
])
def test_iam_004_password_min_length(policy, expected):
    assert statuses(run("CS-IAM-004", snapshot_with({"iam.password_policy": policy}))) == [expected]


@pytest.mark.parametrize("policy, expected", [
    (None, Status.FAIL),
    ({"MinimumPasswordLength": 14}, Status.FAIL),         # reuse prevention not set
    ({"PasswordReusePrevention": 5}, Status.FAIL),
    ({"PasswordReusePrevention": 24}, Status.PASS),       # boundary (CIS 1.9 / AWS maximum)
])
def test_iam_005_password_reuse(policy, expected):
    assert statuses(run("CS-IAM-005", snapshot_with({"iam.password_policy": policy}))) == [expected]


def test_iam_007_unused_credentials():
    snap = at_now(snapshot_with({"iam.credential_report": [
        root_row(password_enabled=True),  # root excluded (covered by CS-IAM-003)
        report_row("active", password_enabled=True, password_last_used=days_ago(5)),
        report_row("stale-pw", password_enabled=True, password_last_used=days_ago(46)),
        report_row("boundary", password_enabled=True, password_last_used=days_ago(45)),
        # Never logged in: judged from creation time.
        report_row("new-never-used", password_enabled=True, user_creation_time=days_ago(10)),
        report_row("old-never-used", password_enabled=True, user_creation_time=days_ago(100)),
        # Active key never used: judged from its rotation (creation) time.
        report_row("idle-key", access_key_1_active=True, access_key_1_last_rotated=days_ago(60)),
        report_row("busy-key", access_key_1_active=True, access_key_1_last_rotated=days_ago(300),
                   access_key_1_last_used_date=days_ago(1)),
        report_row("no-credentials"),
    ]}))
    assert by_user(run("CS-IAM-007", snap)) == {
        "active": Status.PASS, "stale-pw": Status.FAIL, "boundary": Status.PASS,
        "new-never-used": Status.PASS, "old-never-used": Status.FAIL,
        "idle-key": Status.FAIL, "busy-key": Status.PASS,
    }


def test_iam_007_evidence_names_stale_credentials():
    snap = at_now(snapshot_with({"iam.credential_report": [
        report_row("mixed", password_enabled=True, password_last_used=days_ago(1),
                   access_key_2_active=True, access_key_2_last_rotated=days_ago(200)),
    ]}))
    [finding] = run("CS-IAM-007", snap)
    assert finding.status is Status.FAIL
    assert finding.evidence["stale_credentials"] == ["access_key_2"]


def test_iam_008_multiple_active_keys():
    snap = snapshot_with({"iam.credential_report": [
        report_row("one", access_key_1_active=True),
        report_row("two", access_key_1_active=True, access_key_2_active=True),
        report_row("second-slot-only", access_key_2_active=True),
        report_row("none"),
    ]})
    assert by_user(run("CS-IAM-008", snap)) == {
        "one": Status.PASS, "two": Status.FAIL, "second-slot-only": Status.PASS,
    }


def test_iam_009_access_key_rotation():
    snap = at_now(snapshot_with({"iam.credential_report": [
        report_row("fresh", access_key_1_active=True, access_key_1_last_rotated=days_ago(30)),
        report_row("boundary", access_key_1_active=True, access_key_1_last_rotated=days_ago(90)),
        report_row("old", access_key_1_active=True, access_key_1_last_rotated=days_ago(91)),
        # Only the second key is old.
        report_row("mixed", access_key_1_active=True, access_key_1_last_rotated=days_ago(1),
                   access_key_2_active=True, access_key_2_last_rotated=days_ago(400)),
        # An inactive old key is out of scope.
        report_row("inactive-old", access_key_1_active=False, access_key_1_last_rotated=days_ago(400)),
    ]}))
    findings = run("CS-IAM-009", snap)
    assert by_user(findings) == {"fresh": Status.PASS, "boundary": Status.PASS, "old": Status.FAIL,
                                 "mixed": Status.FAIL}
    mixed = next(f for f in findings if f.resource_id.endswith("/mixed"))
    assert "access_key_2" in mixed.message and "access_key_1" not in mixed.message


def _iam_user(name: str, attached=(), inline=()) -> dict:
    return {"name": name, "arn": f"arn:aws:iam::{ACCOUNT}:user/{name}",
            "attached_policies": list(attached) if isinstance(attached, (list, tuple)) else attached,
            "inline_policies": list(inline) if isinstance(inline, (list, tuple)) else inline}


def test_iam_010_user_direct_policies():
    snap = snapshot_with({"iam.users": [
        _iam_user("group-only"),
        _iam_user("attached", attached=["arn:aws:iam::aws:policy/ReadOnlyAccess"]),
        _iam_user("inline", inline=["s3-access"]),
        _iam_user("unknown", inline=access_denied("iam:ListUserPolicies", "global")),
    ]})
    assert by_user(run("CS-IAM-010", snap)) == {
        "group-only": Status.PASS, "attached": Status.FAIL, "inline": Status.FAIL, "unknown": Status.ERROR,
    }


def _policy(name: str, document) -> dict:
    return {"name": name, "arn": f"arn:aws:iam::{ACCOUNT}:policy/{name}", "document": document}


def _doc(*statements) -> dict:
    return {"Version": "2012-10-17", "Statement": list(statements)}


@pytest.mark.parametrize("document, expected", [
    (_doc({"Effect": "Allow", "Action": "*", "Resource": "*"}), Status.FAIL),
    (_doc({"Effect": "Allow", "Action": ["s3:GetObject", "*"], "Resource": ["*"]}), Status.FAIL),
    # Single statement object rather than a list is valid IAM JSON.
    ({"Version": "2012-10-17", "Statement": {"Effect": "Allow", "Action": "*", "Resource": "*"}}, Status.FAIL),
    (_doc({"Effect": "Allow", "Action": "s3:*", "Resource": "*"}), Status.PASS),  # service wildcard only
    (_doc({"Effect": "Allow", "Action": "*", "Resource": "arn:aws:s3:::bucket/*"}), Status.PASS),
    (_doc({"Effect": "Deny", "Action": "*", "Resource": "*"}), Status.PASS),
])
def test_iam_011_full_admin_policies(document, expected):
    snap = snapshot_with({"iam.local_policies": [_policy("p", document)]})
    assert statuses(run("CS-IAM-011", snap)) == [expected]


def test_iam_011_unreadable_document_is_error():
    snap = snapshot_with({"iam.local_policies": [_policy("p", access_denied("iam:GetPolicyVersion", "global"))]})
    assert statuses(run("CS-IAM-011", snap)) == [Status.ERROR]


def test_iam_credential_report_unavailable_propagates():
    """The engine turns DatasetUnavailable into ERROR; the check must not swallow it as PASS."""
    snap = snapshot_with({"iam.credential_report": access_denied("iam:GetCredentialReport", "global")})
    for check_id in ("CS-IAM-003", "CS-IAM-007", "CS-IAM-008", "CS-IAM-009"):
        with pytest.raises(DatasetUnavailable):
            run(check_id, snap)


# ── S3 versioning ────────────────────────────────────────────────────────────
def test_s3_007_bucket_versioning():
    snap = snapshot_with({"s3.buckets": [
        bucket("enabled", versioning={"Status": "Enabled"}),
        bucket("suspended", versioning={"Status": "Suspended"}),
        bucket("never", versioning={}),
        bucket("unknown", versioning=access_denied("s3:GetBucketVersioning")),
    ]})
    findings = run("CS-S3-007", snap)
    assert {f.resource_id: f.status for f in findings} == {
        "arn:aws:s3:::enabled": Status.PASS, "arn:aws:s3:::suspended": Status.FAIL,
        "arn:aws:s3:::never": Status.FAIL, "arn:aws:s3:::unknown": Status.ERROR,
    }
    never = next(f for f in findings if f.resource_id.endswith(":never"))
    assert never.evidence["versioning_status"] == "Never enabled"


# ── RDS ──────────────────────────────────────────────────────────────────────
def _db(identifier: str, public: bool = False, encrypted: bool = True, arn: bool = True) -> dict:
    return {"DBInstanceIdentifier": identifier,
            "DBInstanceArn": f"arn:aws:rds:{REGION}:{ACCOUNT}:db:{identifier}" if arn else None,
            "Engine": "postgres", "PubliclyAccessible": public, "StorageEncrypted": encrypted}


def test_rds_001_public_access():
    snap = snapshot_with({("rds.db_instances", REGION): [_db("private"), _db("public", public=True)]})
    assert {f.resource_id.rsplit(":", 1)[-1]: f.status for f in run("CS-RDS-001", snap, REGION)} == {
        "private": Status.PASS, "public": Status.FAIL}


def test_rds_002_encryption_and_arn_fallback():
    snap = snapshot_with({("rds.db_instances", REGION): [_db("enc"), _db("plain", encrypted=False, arn=False)]})
    findings = run("CS-RDS-002", snap, REGION)
    assert statuses(findings) == [Status.PASS, Status.FAIL]
    assert findings[1].resource_id == f"arn:aws:rds:{REGION}:{ACCOUNT}:db:plain"


def test_rds_no_instances_yields_nothing():
    snap = snapshot_with({("rds.db_instances", REGION): []})
    assert run("CS-RDS-001", snap, REGION) == [] and run("CS-RDS-002", snap, REGION) == []


# ── Network ACLs ─────────────────────────────────────────────────────────────
def _entry(number: int, action: str, protocol: str = "6", ports=(22, 22), cidr: str | None = "0.0.0.0/0",
           cidr6: str | None = None, egress: bool = False) -> dict:
    entry = {"RuleNumber": number, "RuleAction": action, "Protocol": protocol, "Egress": egress}
    if protocol != "-1":
        entry["PortRange"] = {"From": ports[0], "To": ports[1]}
    if cidr:
        entry["CidrBlock"] = cidr
    if cidr6:
        entry["Ipv6CidrBlock"] = cidr6
    return entry


def _nacl(*entries) -> dict:
    return {"NetworkAclId": "acl-1", "VpcId": "vpc-1", "Entries": list(entries)}


def _deny_all(number: int = 32767) -> dict:
    return _entry(number, "deny", protocol="-1")


@pytest.mark.parametrize("entries, expected, exposed_ports", [
    # AWS default NACL: rule 100 allows all traffic from anywhere.
    ([_entry(100, "allow", protocol="-1"), _deny_all()], Status.FAIL, [22, 3389]),
    ([_entry(100, "allow", ports=(22, 22)), _deny_all()], Status.FAIL, [22]),
    ([_entry(100, "allow", ports=(0, 65535)), _deny_all()], Status.FAIL, [22, 3389]),
    # Rule order: an earlier deny wins over a later allow.
    ([_entry(50, "deny", ports=(22, 22)), _entry(100, "allow", protocol="-1"), _deny_all()], Status.FAIL, [3389]),
    ([_entry(50, "deny", ports=(0, 65535)), _entry(100, "allow", protocol="-1"), _deny_all()], Status.PASS, []),
    # Only HTTPS from anywhere.
    ([_entry(100, "allow", ports=(443, 443)), _deny_all()], Status.PASS, []),
    # SSH from a specific network only.
    ([_entry(100, "allow", ports=(22, 22), cidr="203.0.113.0/24"), _deny_all()], Status.PASS, []),
    # UDP (17) never matches TCP admin ports.
    ([_entry(100, "allow", protocol="17", ports=(0, 65535)), _deny_all()], Status.PASS, []),
    # Egress rules are out of scope.
    ([_entry(100, "allow", protocol="-1", egress=True), _deny_all()], Status.PASS, []),
])
def test_net_003_nacl_admin_ports(entries, expected, exposed_ports):
    snap = snapshot_with({("ec2.network_acls", REGION): [_nacl(*entries)]})
    [finding] = run("CS-NET-003", snap, REGION)
    assert finding.status is expected
    assert sorted({e["port"] for e in finding.evidence["exposed"]}) == exposed_ports


def test_net_003_ipv6_any_source():
    nacl = _nacl(_entry(100, "allow", ports=(3389, 3389), cidr=None, cidr6="::/0"), _deny_all())
    [finding] = run("CS-NET-003", snapshot_with({("ec2.network_acls", REGION): [nacl]}), REGION)
    assert finding.status is Status.FAIL
    assert finding.evidence["exposed"] == [{"port": 3389, "source": "::/0", "rule_number": 100}]


# ── IMDSv2 ───────────────────────────────────────────────────────────────────
@pytest.mark.parametrize("state, options, expected", [
    ("running", {"HttpTokens": "required", "HttpEndpoint": "enabled"}, [Status.PASS]),
    ("running", {"HttpTokens": "optional", "HttpEndpoint": "enabled"}, [Status.FAIL]),
    ("stopped", {"HttpTokens": "optional", "HttpEndpoint": "enabled"}, [Status.FAIL]),  # can be restarted
    ("running", {"HttpTokens": "optional", "HttpEndpoint": "disabled"}, [Status.PASS]),  # IMDS off
    ("running", {}, [Status.FAIL]),  # unknown options are not assumed safe
    ("terminated", {"HttpTokens": "optional", "HttpEndpoint": "enabled"}, []),
])
def test_net_007_imdsv2(state, options, expected):
    instance = {"InstanceId": "i-1", "State": state, "MetadataOptions": options}
    assert statuses(run("CS-NET-007", snapshot_with({("ec2.instances", REGION): [instance]}), REGION)) == expected


# ── VPC flow logs ────────────────────────────────────────────────────────────
def test_net_008_vpc_flow_logs():
    snap = snapshot_with({
        ("ec2.vpcs", REGION): [{"VpcId": "vpc-a", "IsDefault": True}, {"VpcId": "vpc-b", "IsDefault": False},
                               {"VpcId": "vpc-c", "IsDefault": False}],
        ("ec2.flow_logs", REGION): [
            {"ResourceId": "vpc-a", "FlowLogStatus": "ACTIVE"},
            {"ResourceId": "vpc-b", "FlowLogStatus": "FAILED"},  # a broken flow log is not logging
            {"ResourceId": "subnet-1", "FlowLogStatus": "ACTIVE"},  # subnet-level only
        ],
    })
    assert {f.resource_id.rsplit("/", 1)[-1]: f.status for f in run("CS-NET-008", snap, REGION)} == {
        "vpc-a": Status.PASS, "vpc-b": Status.FAIL, "vpc-c": Status.FAIL}


# ── CloudTrail ───────────────────────────────────────────────────────────────
def _trail(name: str, multi: bool = True, logging=True, validation: bool = True) -> dict:
    return {"Name": name, "TrailARN": f"arn:aws:cloudtrail:{REGION}:{ACCOUNT}:trail/{name}", "HomeRegion": REGION,
            "IsMultiRegionTrail": multi, "LogFileValidationEnabled": validation, "IsLogging": logging}


@pytest.mark.parametrize("trails, expected", [
    ([], Status.FAIL),
    ([_trail("org")], Status.PASS),
    ([_trail("single", multi=False)], Status.FAIL),
    ([_trail("stopped", logging=False)], Status.FAIL),
    ([_trail("stopped", logging=False), _trail("active")], Status.PASS),
    # The only multi-region trail's status is unreadable: report ERROR, do not guess.
    ([_trail("unknown", logging=access_denied("cloudtrail:GetTrailStatus"))], Status.ERROR),
    # A readable active trail makes the unreadable one irrelevant.
    ([_trail("unknown", logging=access_denied("cloudtrail:GetTrailStatus")), _trail("active")], Status.PASS),
])
def test_log_001_multi_region_trail(trails, expected):
    assert statuses(run("CS-LOG-001", snapshot_with({"cloudtrail.trails": trails}))) == [expected]


def test_log_002_log_file_validation():
    snap = snapshot_with({"cloudtrail.trails": [_trail("good"), _trail("bad", validation=False)]})
    assert {f.resource_id.rsplit("/", 1)[-1]: f.status for f in run("CS-LOG-002", snap)} == {
        "good": Status.PASS, "bad": Status.FAIL}


def test_log_002_no_trails_yields_nothing():
    assert run("CS-LOG-002", snapshot_with({"cloudtrail.trails": []})) == []
