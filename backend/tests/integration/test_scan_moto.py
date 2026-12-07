"""End-to-end scan pipeline against moto's in-memory AWS.

moto emulates AWS APIs; it does not reproduce every AWS behaviour, so these
tests verify collector parsing and pipeline wiring, not real-world accuracy
(that is measured against a real sandbox account in Phase 7).
"""

from __future__ import annotations

import json

import boto3
import pytest
from moto import mock_aws

from cloudsentry.aws.session import create_session
from cloudsentry.catalogue import load_catalogue
from cloudsentry.rules import Status
from cloudsentry.scanner import run_scan

REGION = "us-east-1"


@pytest.fixture
def aws():
    with mock_aws():
        yield


def _seed_misconfigured_and_secure():
    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="secure-bucket")
    s3.put_public_access_block(Bucket="secure-bucket", PublicAccessBlockConfiguration={
        "BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True})
    s3.put_bucket_policy(Bucket="secure-bucket", Policy=json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyHTTP", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": ["arn:aws:s3:::secure-bucket", "arn:aws:s3:::secure-bucket/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]}))

    s3.create_bucket(Bucket="public-acl-bucket")
    s3.put_bucket_acl(Bucket="public-acl-bucket", ACL="public-read")

    ec2 = boto3.client("ec2", region_name=REGION)
    vpc_id = ec2.describe_vpcs()["Vpcs"][0]["VpcId"]
    open_ssh = ec2.create_security_group(GroupName="open-ssh", Description="test", VpcId=vpc_id)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=open_ssh, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])
    restricted = ec2.create_security_group(GroupName="restricted", Description="test", VpcId=vpc_id)["GroupId"]
    ec2.authorize_security_group_ingress(GroupId=restricted, IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "203.0.113.0/24"}]}])

    iam = boto3.client("iam")
    iam.create_user(UserName="console-no-mfa")
    iam.create_login_profile(UserName="console-no-mfa", Password="Correct-Horse-Battery-9")
    return open_ssh, restricted


def _index(results):
    return {(r.check_id, r.resource_id): r.status for r in results}


def test_scan_detects_seeded_misconfigurations(aws):
    open_ssh, restricted = _seed_misconfigured_and_secure()
    account_id = boto3.client("sts").get_caller_identity()["Account"]

    outcome = run_scan(create_session(None, REGION), account_id, [REGION])
    index = _index(outcome.results)

    assert index[("CS-S3-003", "arn:aws:s3:::public-acl-bucket")] is Status.FAIL
    assert index[("CS-S3-003", "arn:aws:s3:::secure-bucket")] is Status.PASS
    assert index[("CS-S3-002", "arn:aws:s3:::secure-bucket")] is Status.PASS
    assert index[("CS-S3-002", "arn:aws:s3:::public-acl-bucket")] is Status.FAIL
    assert index[("CS-S3-005", "arn:aws:s3:::secure-bucket")] is Status.PASS
    assert index[("CS-S3-005", "arn:aws:s3:::public-acl-bucket")] is Status.FAIL

    sg_arn = f"arn:aws:ec2:{REGION}:{account_id}:security-group/"
    assert index[("CS-NET-001", sg_arn + open_ssh)] is Status.FAIL
    assert index[("CS-NET-001", sg_arn + restricted)] is Status.PASS

    assert index[("CS-IAM-006", f"arn:aws:iam::{account_id}:user/console-no-mfa")] is Status.FAIL

    # Every catalogued check produced at least one result.
    assert {r.check_id for r in outcome.results} >= {
        "CS-IAM-001", "CS-IAM-002", "CS-IAM-006", "CS-S3-001", "CS-S3-002", "CS-S3-003", "CS-S3-004",
        "CS-S3-005", "CS-EBS-001", "CS-NET-001", "CS-NET-002", "CS-NET-004", "CS-NET-005", "CS-NET-006",
    }


def test_scan_never_reports_pass_for_errors(aws):
    _seed_misconfigured_and_secure()
    account_id = boto3.client("sts").get_caller_identity()["Account"]
    outcome = run_scan(create_session(None, REGION), account_id, [REGION])
    failed_calls = {e.api_call for e in outcome.snapshot.errors}
    for r in outcome.results:
        if r.status is Status.ERROR:
            assert r.evidence.get("api_call") in failed_calls or r.resource_id == "*"


ADMIN_POLICY = json.dumps({"Version": "2012-10-17",
                           "Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})
SCOPED_POLICY = json.dumps({"Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})


def _seed_phase4():
    """One secure and one misconfigured resource per Phase 4 check that moto can emulate."""
    iam = boto3.client("iam")
    iam.update_account_password_policy(MinimumPasswordLength=8)  # IAM-004 FAIL, IAM-005 FAIL (reuse unset)
    admin = iam.create_policy(PolicyName="full-admin", PolicyDocument=ADMIN_POLICY)["Policy"]["Arn"]
    scoped = iam.create_policy(PolicyName="scoped", PolicyDocument=SCOPED_POLICY)["Policy"]["Arn"]
    iam.create_user(UserName="direct-admin")
    iam.attach_user_policy(UserName="direct-admin", PolicyArn=admin)  # IAM-010 FAIL, IAM-011 FAIL
    iam.create_group(GroupName="readers")
    iam.attach_group_policy(GroupName="readers", PolicyArn=scoped)  # IAM-011 PASS
    iam.create_user(UserName="group-member")
    iam.add_user_to_group(GroupName="readers", UserName="group-member")  # IAM-010 PASS
    iam.create_user(UserName="two-keys")
    iam.create_access_key(UserName="two-keys")
    iam.create_access_key(UserName="two-keys")  # IAM-008 FAIL

    s3 = boto3.client("s3", region_name=REGION)
    s3.create_bucket(Bucket="versioned")
    s3.put_bucket_versioning(Bucket="versioned", VersioningConfiguration={"Status": "Enabled"})
    s3.create_bucket(Bucket="unversioned")
    s3.create_bucket(Bucket="trail-logs")

    rds = boto3.client("rds", region_name=REGION)
    common = {"DBInstanceClass": "db.t3.micro", "Engine": "postgres", "MasterUsername": "admin_user",
              "MasterUserPassword": "Test-Only-Password-1", "AllocatedStorage": 20}
    rds.create_db_instance(DBInstanceIdentifier="db-good", PubliclyAccessible=False, StorageEncrypted=True, **common)
    rds.create_db_instance(DBInstanceIdentifier="db-bad", PubliclyAccessible=True, StorageEncrypted=False, **common)

    ec2 = boto3.client("ec2", region_name=REGION)
    image = ec2.describe_images()["Images"][0]["ImageId"]
    v1 = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1,
                           MetadataOptions={"HttpTokens": "optional", "HttpEndpoint": "enabled"})
    v2 = ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1,
                           MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"})
    logged_vpc = ec2.create_vpc(CidrBlock="10.10.0.0/16")["Vpc"]["VpcId"]
    ec2.create_flow_logs(ResourceIds=[logged_vpc], ResourceType="VPC", TrafficType="ALL",
                         LogDestinationType="s3", LogDestination="arn:aws:s3:::trail-logs")

    cloudtrail = boto3.client("cloudtrail", region_name=REGION)
    cloudtrail.create_trail(Name="single-region", S3BucketName="trail-logs", IsMultiRegionTrail=False,
                            EnableLogFileValidation=False)
    cloudtrail.start_logging(Name="single-region")
    return {"imdsv1": v1["Instances"][0]["InstanceId"], "imdsv2": v2["Instances"][0]["InstanceId"],
            "logged_vpc": logged_vpc}


def test_scan_detects_seeded_phase4_misconfigurations(aws):
    ids = _seed_phase4()
    account_id = boto3.client("sts").get_caller_identity()["Account"]
    outcome = run_scan(create_session(None, REGION), account_id, [REGION])
    index = _index(outcome.results)

    def status(check_id: str, resource: str) -> Status:
        return index[(check_id, resource)]

    user = f"arn:aws:iam::{account_id}:user/"
    policy = f"arn:aws:iam::{account_id}:policy/"
    assert status("CS-IAM-004", account_id) is Status.FAIL
    assert status("CS-IAM-005", account_id) is Status.FAIL
    assert status("CS-IAM-010", user + "direct-admin") is Status.FAIL
    assert status("CS-IAM-010", user + "group-member") is Status.PASS
    assert status("CS-IAM-011", policy + "full-admin") is Status.FAIL
    assert status("CS-IAM-011", policy + "scoped") is Status.PASS
    assert status("CS-IAM-008", user + "two-keys") is Status.FAIL

    assert status("CS-S3-007", "arn:aws:s3:::versioned") is Status.PASS
    assert status("CS-S3-007", "arn:aws:s3:::unversioned") is Status.FAIL

    db = f"arn:aws:rds:{REGION}:{account_id}:db:"
    assert status("CS-RDS-001", db + "db-good") is Status.PASS
    assert status("CS-RDS-001", db + "db-bad") is Status.FAIL
    assert status("CS-RDS-002", db + "db-good") is Status.PASS
    assert status("CS-RDS-002", db + "db-bad") is Status.FAIL

    instance = f"arn:aws:ec2:{REGION}:{account_id}:instance/"
    assert status("CS-NET-007", instance + ids["imdsv1"]) is Status.FAIL
    assert status("CS-NET-007", instance + ids["imdsv2"]) is Status.PASS
    vpcs = {r.resource_id: r.status for r in outcome.results if r.check_id == "CS-NET-008"}
    assert vpcs.pop(f"arn:aws:ec2:{REGION}:{account_id}:vpc/{ids['logged_vpc']}") is Status.PASS
    assert vpcs and all(s is Status.FAIL for s in vpcs.values())  # default VPC has no flow log

    trail = f"arn:aws:cloudtrail:{REGION}:{account_id}:trail/single-region"
    assert status("CS-LOG-001", account_id) is Status.FAIL  # only a single-region trail
    assert status("CS-LOG-002", trail) is Status.FAIL

    # All 30 catalogued checks ran and produced a result.
    assert {r.check_id for r in outcome.results} == set(load_catalogue().checks)
