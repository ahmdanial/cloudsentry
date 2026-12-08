"""Demo mode: run CloudSentry against simulated AWS accounts, with no real AWS access.

``python -m cloudsentry --demo`` starts the normal API, but every AWS call is answered
by moto, an in-process AWS emulator. Four simulated SME accounts are created, each
with a different, known security set-up, so the whole workflow (add account, scan,
dashboard, compliance, PDF) can be shown without an AWS account, internet access,
cost or SSO logins.

Safety:
- The emulator is started *before* anything else touches boto3, and fake credentials
  are set while the real AWS config and credentials files are hidden. If the emulator
  were not active, every call would fail with invalid credentials instead of reaching
  a real account.
- ``seed_account`` creates resources, so it refuses to run unless the caller identity
  is moto's built-in emulated user. The scanner itself still uses the normal
  read-only guard.
- Demo data is kept in a new temporary folder, never in the real database.
- The UI, the HTML report and the PDF all say the results are simulated.

moto is an optional dependency: install it with ``pip install -e ".[demo]"``.
"""

from __future__ import annotations

import json
import os
import tempfile
from dataclasses import dataclass, field
from pathlib import Path

import boto3

from cloudsentry.aws.session import AwsProvider, _block_mutating_calls, create_session
from cloudsentry.config import Settings

REGION = "us-east-1"
EMULATOR_ACCOUNT = "123456789012"  # moto's default account
EMULATOR_ARN = f"arn:aws:sts::{EMULATOR_ACCOUNT}:user/moto"  # moto's default caller identity


@dataclass(frozen=True)
class DemoAccount:
    business: str
    account_id: str
    story: str
    flags: dict = field(default_factory=dict)


# Profile name -> simulated account. All start from the same hardened baseline and then
# get only the misconfigurations in ``flags`` (see ``seed_account``).
DEMO_ACCOUNTS: dict[str, DemoAccount] = {
    "demo-retail-shop": DemoAccount(
        "Retail shop", EMULATOR_ACCOUNT,
        "Public S3 bucket, a console user without MFA, SSH open to the internet and no CloudTrail",
        {"user_mfa": False, "public_bucket": True, "ssh_open": True, "cloudtrail": False}),
    "demo-dental-clinic": DemoAccount(
        "Dental clinic", "111111111111",
        "Logging and MFA in place, but SSH and RDP open to the internet and KMS key rotation off",
        {"ssh_open": True, "rdp_open_ipv6": True, "kms_rotation": False}),
    "demo-accounting-firm": DemoAccount(
        "Accounting firm", "222222222222", "Fully hardened: every check passes", {}),
    "demo-tech-startup": DemoAccount(
        "Tech startup", "333333333333",
        "A console user without MFA, RDP open to the internet and KMS key rotation off",
        {"user_mfa": False, "rdp_open_ipv6": True, "kms_rotation": False}),
}


class DemoNotAvailable(RuntimeError):
    """Raised when demo mode cannot start (moto missing)."""


class EmulatorRequired(RuntimeError):
    """Raised when seeding is attempted outside the AWS emulator."""


# ── seeding (emulator only) ──────────────────────────────────────────────────
BPA_ON = {"BlockPublicAcls": True, "IgnorePublicAcls": True, "BlockPublicPolicy": True, "RestrictPublicBuckets": True}
SCOPED_POLICY = json.dumps({"Version": "2012-10-17",
                            "Statement": [{"Effect": "Allow", "Action": "s3:GetObject", "Resource": "*"}]})


def _deny_http(bucket: str) -> str:
    return json.dumps({"Version": "2012-10-17", "Statement": [{
        "Sid": "DenyHTTP", "Effect": "Deny", "Principal": "*", "Action": "s3:*",
        "Resource": [f"arn:aws:s3:::{bucket}", f"arn:aws:s3:::{bucket}/*"],
        "Condition": {"Bool": {"aws:SecureTransport": "false"}}}]})


def _secure_bucket(s3, name: str, block_public: bool = True) -> None:
    s3.create_bucket(Bucket=name)
    if block_public:
        s3.put_public_access_block(Bucket=name, PublicAccessBlockConfiguration=BPA_ON)
    s3.put_bucket_versioning(Bucket=name, VersioningConfiguration={"Status": "Enabled"})
    s3.put_bucket_policy(Bucket=name, Policy=_deny_http(name))


def require_emulator() -> None:
    """Refuse to create resources unless boto3 is answered by moto."""
    try:
        arn = boto3.client("sts", region_name=REGION).get_caller_identity()["Arn"]
    except Exception as exc:  # no emulator: fake credentials are rejected
        raise EmulatorRequired("The AWS emulator is not active; refusing to create resources") from exc
    if arn != EMULATOR_ARN:
        raise EmulatorRequired(f"Caller {arn} is not the emulator's user; refusing to create resources")


def seed_account(account_id: str, *, user_mfa: bool = True, public_bucket: bool = False, ssh_open: bool = False,
                 rdp_open_ipv6: bool = False, cloudtrail: bool = True, kms_rotation: bool = True,
                 session: boto3.Session | None = None, prefix: str = "") -> None:
    """Create a hardened baseline for every implemented check, plus the requested misconfigurations.

    Emulator only. ``session`` targets another emulated account; ``prefix`` keeps S3 bucket
    names, which are global across accounts, unique when several accounts are seeded.
    """
    require_emulator()
    from moto.iam.models import iam_backends
    # moto hard-codes root MFA as off and has no API to enable it; a real hardened account has it on.
    iam_backends[account_id]["global"].account_summary._account_mfa_enabled = 1

    aws = session or boto3
    data_bucket, log_bucket, web_bucket = f"{prefix}company-data", f"{prefix}audit-trail-logs", f"{prefix}public-website"
    iam = aws.client("iam")
    iam.update_account_password_policy(MinimumPasswordLength=14, PasswordReusePrevention=24)
    iam.create_group(GroupName="readers")
    policy_arn = iam.create_policy(PolicyName="scoped-read", PolicyDocument=SCOPED_POLICY)["Policy"]["Arn"]
    iam.attach_group_policy(GroupName="readers", PolicyArn=policy_arn)
    iam.create_user(UserName="alice")
    iam.add_user_to_group(GroupName="readers", UserName="alice")
    iam.create_login_profile(UserName="alice", Password="Emulator-Only-Pass-9!")
    if user_mfa:
        serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice")["VirtualMFADevice"]["SerialNumber"]
        iam.enable_mfa_device(UserName="alice", SerialNumber=serial,
                              AuthenticationCode1="123456", AuthenticationCode2="654321")

    s3 = aws.client("s3", region_name=REGION)
    if not public_bucket:
        aws.client("s3control", region_name=REGION).put_public_access_block(
            AccountId=account_id, PublicAccessBlockConfiguration=BPA_ON)
    _secure_bucket(s3, data_bucket)
    _secure_bucket(s3, log_bucket)
    if public_bucket:
        _secure_bucket(s3, web_bucket, block_public=False)
        s3.put_bucket_acl(Bucket=web_bucket, ACL="public-read")

    ec2 = aws.client("ec2", region_name=REGION)
    ec2.enable_ebs_encryption_by_default()
    vpcs = [v["VpcId"] for v in ec2.describe_vpcs()["Vpcs"]]
    ec2.create_flow_logs(ResourceIds=vpcs, ResourceType="VPC", TrafficType="ALL",
                         LogDestinationType="s3", LogDestination=f"arn:aws:s3:::{log_bucket}")
    for group in ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["default"]}])["SecurityGroups"]:
        if group["IpPermissions"]:
            ec2.revoke_security_group_ingress(GroupId=group["GroupId"], IpPermissions=group["IpPermissions"])
        if group["IpPermissionsEgress"]:
            ec2.revoke_security_group_egress(GroupId=group["GroupId"], IpPermissions=group["IpPermissionsEgress"])
    for nacl in ec2.describe_network_acls()["NetworkAcls"]:
        for number, port in ((10, 22), (11, 3389)):
            ec2.create_network_acl_entry(NetworkAclId=nacl["NetworkAclId"], RuleNumber=number, Protocol="6",
                                         RuleAction="deny", Egress=False, CidrBlock="0.0.0.0/0",
                                         PortRange={"From": port, "To": port})
            ec2.create_network_acl_entry(NetworkAclId=nacl["NetworkAclId"], RuleNumber=number + 10, Protocol="6",
                                         RuleAction="deny", Egress=False, Ipv6CidrBlock="::/0",
                                         PortRange={"From": port, "To": port})
    web = ec2.create_security_group(GroupName="web", Description="HTTPS only", VpcId=vpcs[0])["GroupId"]
    rules = [{"IpProtocol": "tcp", "FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]
    if ssh_open:
        rules.append({"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]})
    if rdp_open_ipv6:
        rules.append({"IpProtocol": "tcp", "FromPort": 3389, "ToPort": 3389, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]})
    ec2.authorize_security_group_ingress(GroupId=web, IpPermissions=rules)
    image = ec2.describe_images()["Images"][0]["ImageId"]
    ec2.run_instances(ImageId=image, MinCount=1, MaxCount=1, SecurityGroupIds=[web],
                      MetadataOptions={"HttpTokens": "required", "HttpEndpoint": "enabled"})

    aws.client("rds", region_name=REGION).create_db_instance(
        DBInstanceIdentifier="orders-db", DBInstanceClass="db.t3.micro", Engine="postgres",
        MasterUsername="app_admin", MasterUserPassword="Emulator-Only-Pass-1", AllocatedStorage=20,
        PubliclyAccessible=False, StorageEncrypted=True)

    kms = aws.client("kms", region_name=REGION)
    key_arn = kms.create_key(Description="application data key")["KeyMetadata"]["Arn"]
    if kms_rotation:
        kms.enable_key_rotation(KeyId=key_arn)

    if cloudtrail:
        trail = aws.client("cloudtrail", region_name=REGION)
        trail.create_trail(Name="org-audit", S3BucketName=log_bucket, IsMultiRegionTrail=True,
                           EnableLogFileValidation=True, KmsKeyId=key_arn)
        trail.start_logging(Name="org-audit")


# ── provider ─────────────────────────────────────────────────────────────────
def _assumed_role_credentials(account_id: str) -> dict:
    credentials = boto3.client("sts", region_name=REGION).assume_role(
        RoleArn=f"arn:aws:iam::{account_id}:role/CloudSentryReadOnly", RoleSessionName="cloudsentry")["Credentials"]
    return {"aws_access_key_id": credentials["AccessKeyId"], "aws_secret_access_key": credentials["SecretAccessKey"],
            "aws_session_token": credentials["SessionToken"], "region_name": REGION}


class DemoProvider(AwsProvider):
    """Maps each demo profile to a different emulated account, the way real SSO profiles map to accounts.

    Must be created while the emulator is active.
    """

    def __init__(self, accounts: dict[str, DemoAccount] = DEMO_ACCOUNTS) -> None:
        self.accounts = accounts
        self.emulator = None  # the running moto mock, set by start_demo
        self.credentials = {profile: _assumed_role_credentials(a.account_id)
                            for profile, a in accounts.items() if a.account_id != EMULATOR_ACCOUNT}

    def available_profiles(self) -> list[str]:
        return sorted(self.accounts)

    def available_regions(self) -> list[str]:
        return [REGION]  # the only region the demo accounts are seeded in

    def create_session(self, profile_name: str) -> boto3.Session:
        if profile_name not in self.credentials:
            return create_session(None, REGION)
        session = boto3.Session(**self.credentials[profile_name])
        session.events.register("before-call", _block_mutating_calls)  # same read-only guard as production
        return session

    def seed_all(self) -> None:
        for profile, account in self.accounts.items():
            seed_session = boto3.Session(**self.credentials[profile]) if profile in self.credentials else None
            seed_account(account.account_id, session=seed_session, prefix=f"{profile.removeprefix('demo-')}-",
                         **account.flags)


# ── start-up ─────────────────────────────────────────────────────────────────
def _isolate_from_real_aws(scratch: Path) -> None:
    """Fake credentials, and hide the user's real AWS config and credentials files."""
    os.environ.update({
        "AWS_ACCESS_KEY_ID": "demo-not-a-real-key", "AWS_SECRET_ACCESS_KEY": "demo-not-a-real-secret",
        "AWS_SESSION_TOKEN": "demo-not-a-real-token", "AWS_DEFAULT_REGION": REGION,
        "AWS_CONFIG_FILE": str(scratch / "no-aws-config"),
        "AWS_SHARED_CREDENTIALS_FILE": str(scratch / "no-aws-credentials"),
    })
    os.environ.pop("AWS_PROFILE", None)


def start_demo(data_dir: Path | None = None) -> tuple[Settings, DemoProvider]:
    """Start the emulator, seed the demo accounts and return settings for a demo app.

    The emulator stays active for the rest of the process.
    """
    try:
        from moto import mock_aws
    except ImportError as exc:
        raise DemoNotAvailable('Demo mode needs moto. Install it with: pip install -e ".[demo]"') from exc

    data_dir = data_dir or Path(tempfile.mkdtemp(prefix="cloudsentry-demo-"))
    data_dir.mkdir(parents=True, exist_ok=True)
    _isolate_from_real_aws(data_dir)
    emulator = mock_aws()
    emulator.start()

    import cloudsentry.collectors.iam as iam_collector
    iam_collector.REPORT_POLL_SECONDS = 0  # the emulator builds the credential report at once

    provider = DemoProvider()
    provider.emulator = emulator  # kept so tests can stop it
    provider.seed_all()
    settings = Settings(
        data_dir=data_dir,
        database_url=f"sqlite:///{(data_dir / 'cloudsentry-demo.db').as_posix()}",
        cors_origins=("http://localhost:5173", "http://127.0.0.1:5173"),
        demo=True,
    )
    return settings, provider
