# First Sandbox Scan: Setup and Permission Check

> **Update (2026-11-04).** A first real scan has run, and an organization SCP blocked EC2, RDS, CloudTrail and account-level S3 calls: see `09-phase7-integration-and-testing.md` §3. The paper check below therefore remains unconfirmed for those services. The seed script now has more resources and optional tiers: see §5 of that document for the current procedure, which replaces section 3 here.

## 1. Permission coverage (checked 2026-11-03)

Every AWS action the collectors call was compared with the AWS managed **SecurityAudit** policy, **version v94** (last edited 30 September 2026, from the AWS Managed Policy Reference). **SecurityAudit covers all 27 actions by itself.** ViewOnlyAccess is not needed for the current collectors. Attach it anyway, because it does no harm and gives room for checks added later.

| Service | Action (IAM) | Granted by SecurityAudit statement |
|---|---|---|
| STS | `sts:GetCallerIdentity` | No permission needed |
| IAM | `iam:GenerateCredentialReport` | explicit |
| IAM | `iam:GetCredentialReport`, `GetPolicyVersion`, `GetAccountSummary`, `GetAccountPasswordPolicy` | `iam:Get*` |
| IAM | `iam:ListUsers`, `ListAttachedUserPolicies`, `ListUserPolicies`, `ListPolicies` | `iam:List*` |
| S3 | `s3:ListAllMyBuckets` (API `ListBuckets`) | explicit |
| S3 | `s3:GetBucketLocation`, `GetBucketPolicy`, `GetBucketVersioning`, `GetBucketAcl`, `GetBucketPolicyStatus`, `GetBucketLogging`, `GetBucketPublicAccessBlock` (API `GetPublicAccessBlock`) | `s3:GetBucket*` |
| S3 Control | `s3:GetAccountPublicAccessBlock` | explicit |
| EC2 | `ec2:DescribeSecurityGroups`, `DescribeNetworkAcls`, `DescribeInstances`, `DescribeVpcs`, `DescribeFlowLogs` | `ec2:Describe*` |
| EC2 | `ec2:GetEbsEncryptionByDefault` | explicit |
| RDS | `rds:DescribeDBInstances` | `rds:Describe*` |
| CloudTrail | `cloudtrail:DescribeTrails`, `cloudtrail:GetTrailStatus` | explicit |

How the check was done: the boto3 calls in `backend/cloudsentry/collectors/*.py` and `aws/session.py` were listed, mapped to IAM action names, and each one was matched against the actions and wildcards in the policy JSON. The policy has no `Deny` statements. The client-side guard (`READ_ONLY_PREFIXES` together with the `GenerateCredentialReport` exception) allows every one of these calls.

**This is a paper check.** The real scan must still confirm it. Things that can block a call even when the policy allows it:

- Service Control Policies (SCPs) in an AWS Organization
- Permission boundaries
- Bucket policies that explicitly deny the scanner role
- Regions that are not enabled in the account

After the first scan, `GET /api/scans/{id}/errors` should contain no `AccessDenied` entries. If it does, write down the action and the cause.

## 2. Sandbox account setup (done by the account owner)

1. **Create a separate AWS account** for testing, ideally a member account under AWS Organizations. Do not use a production or personal account that holds real data. Turn on a billing alarm (for example, USD 5).
2. **Turn on IAM Identity Center** in the management account. Create a user for yourself.
3. **Create a permission set** called `CloudSentryReadOnly`. Attach the AWS managed policies `SecurityAudit` and `ViewOnlyAccess`. Set the session duration to 1 hour.
4. **Create a second permission set** called `CloudSentrySeeder` with the AWS managed policy `AdministratorAccess`. It is only used to create and delete the test resources. CloudSentry never uses it.
5. **Assign** your user both permission sets on the sandbox account.
6. **Seed test resources** with `scripts/sandbox/seed.sh` (section 3). The script creates two S3 buckets, five security groups with no instances attached, an IAM user that has `AWSDenyAll` and two discarded access keys, an IAM group with no members that has a `*:*` policy attached, and a weak password policy. It costs nothing, and nothing it creates is reachable from the internet. Remove everything with `scripts/sandbox/teardown.sh` after the scan.

## 3. Local profiles, seed and scan

Use the SSO start URL and the region shown on the IAM Identity Center dashboard. Create two profiles: one for `CloudSentryReadOnly` and one for `CloudSentrySeeder`.

```bash
aws configure sso --profile cloudsentry-sandbox
```

```bash
aws configure sso --profile cloudsentry-admin
```

```bash
aws sso login --profile cloudsentry-sandbox
```

```bash
aws sts get-caller-identity --profile cloudsentry-sandbox
```

The ARN should contain `AWSReservedSSO_CloudSentryReadOnly`. Seed the account from Git Bash. The script refuses to run if the profile points at a different account ID:

```bash
bash scripts/sandbox/seed.sh <ACCOUNT_ID> cloudsentry-admin ap-southeast-1
```

Then follow the API steps in `backend/README.md`: register the account with `"profile_name": "cloudsentry-sandbox"`, start a scan, and read `/results` and `/errors`. When you are done:

```bash
bash scripts/sandbox/teardown.sh <ACCOUNT_ID> cloudsentry-admin ap-southeast-1
```

## 4. What to record for the report

- The scan status (`completed` or `partial`) and the number of collection errors, grouped by action and error code
- Any check that came back `ERROR` and the reason
- Whether each seeded misconfiguration produced the expected `FAIL`
- The SecurityAudit policy version in use at scan time (shown on the policy page in the IAM console)
