#!/usr/bin/env bash
# Seed a SANDBOX AWS account with known secure and misconfigured resources, so the
# accuracy of CloudSentry can be measured against scripts/sandbox/ground_truth.yaml.
#
# Usage:  scripts/sandbox/seed.sh <expected-account-id> [profile] [region] [--public] [--trail] [--compute]
# Undo:   scripts/sandbox/teardown.sh <expected-account-id> [profile] [region]
#
# Tiers:
#   base       Always. Free. No instances, no public buckets; IAM identities are denied everything.
#   --public   Two EMPTY buckets that really are public (ACL and policy). Free, no data at risk.
#              Refuses to run if account-level Block Public Access is on; it never changes that setting.
#   --trail    One logging multi-region trail and one stopped trail. Small S3 storage cost.
#   --compute  Two t3.micro EC2 instances and two db.t3.micro RDS instances, not reachable from the
#              internet. BILLED while they exist: run teardown.sh straight after the scan.
#
# Run from Git Bash on Windows. Only ever use a sandbox account holding no real data.
set -euo pipefail

EXPECTED_ACCOUNT="${1:?usage: seed.sh <expected-account-id> [profile] [region] [--public] [--trail] [--compute]}"
export AWS_PROFILE="${2:-cloudsentry-admin}"
export AWS_REGION="${3:-ap-southeast-1}"
export AWS_PAGER=""
export MSYS_NO_PATHCONV=1   # stop Git Bash rewriting arguments such as /aws/service/...
shift $(( $# < 3 ? $# : 3 ))

WITH_PUBLIC=0; WITH_TRAIL=0; WITH_COMPUTE=0
for arg in "$@"; do
  case "$arg" in
    --public) WITH_PUBLIC=1 ;;
    --trail) WITH_TRAIL=1 ;;
    --compute) WITH_COMPUTE=1 ;;
    *) echo "Unknown option: $arg" >&2; exit 2 ;;
  esac
done

# aws.exe prints CRLF on Windows, which would corrupt every captured ID.
aws() { command aws "$@" | tr -d '\r'; }

ACCOUNT=$(aws sts get-caller-identity --query Account --output text)
if [ "$ACCOUNT" != "$EXPECTED_ACCOUNT" ]; then
  echo "Refusing: profile $AWS_PROFILE is account $ACCOUNT, expected $EXPECTED_ACCOUNT" >&2
  exit 1
fi

PREFIX=cloudsentry-test
BAD_BUCKET="$PREFIX-bad-$ACCOUNT"
GOOD_BUCKET="$PREFIX-good-$ACCOUNT"
LOG_BUCKET="$PREFIX-logs-$ACCOUNT"
TAG="Key=Project,Value=$PREFIX"
SEEDED="$(dirname "$0")/seeded-resources.txt"
: > "$SEEDED"
record() { echo "$1=$2" >> "$SEEDED"; }

make_bucket() {
  if [ "$AWS_REGION" = "us-east-1" ]; then
    aws s3api create-bucket --bucket "$1" >/dev/null
  else
    aws s3api create-bucket --bucket "$1" --create-bucket-configuration "LocationConstraint=$AWS_REGION" >/dev/null
  fi
  aws s3api put-bucket-tagging --bucket "$1" --tagging "TagSet=[{$TAG}]"
}

echo "== S3 ($AWS_REGION)"
for b in "$BAD_BUCKET" "$GOOD_BUCKET" "$LOG_BUCKET"; do make_bucket "$b"; done
# Bad: bucket Block Public Access off (S3-002), no versioning (S3-007), no HTTPS-only
# policy (S3-005). Nothing is made public.
aws s3api delete-public-access-block --bucket "$BAD_BUCKET"
# Good: all four BPA flags on, versioning on, deny insecure transport.
aws s3api put-public-access-block --bucket "$GOOD_BUCKET" --public-access-block-configuration \
  BlockPublicAcls=true,IgnorePublicAcls=true,BlockPublicPolicy=true,RestrictPublicBuckets=true
aws s3api put-bucket-versioning --bucket "$GOOD_BUCKET" --versioning-configuration Status=Enabled
aws s3api put-bucket-policy --bucket "$GOOD_BUCKET" --policy "{
  \"Version\": \"2012-10-17\",
  \"Statement\": [{\"Sid\": \"DenyInsecureTransport\", \"Effect\": \"Deny\", \"Principal\": \"*\",
    \"Action\": \"s3:*\", \"Resource\": [\"arn:aws:s3:::$GOOD_BUCKET\", \"arn:aws:s3:::$GOOD_BUCKET/*\"],
    \"Condition\": {\"Bool\": {\"aws:SecureTransport\": \"false\"}}}]}"

echo "== Security groups (default VPC, no instances attached)"
VPC=$(aws ec2 describe-vpcs --filters Name=isDefault,Values=true --query 'Vpcs[0].VpcId' --output text)
if [ "$VPC" = "None" ]; then echo "No default VPC in $AWS_REGION" >&2; exit 1; fi
make_sg() {
  aws ec2 create-security-group --vpc-id "$VPC" --group-name "$PREFIX-$1" \
    --description "CloudSentry test: $1" \
    --tag-specifications "ResourceType=security-group,Tags=[{$TAG}]" \
    --query GroupId --output text
}
SG=$(make_sg ssh-open);  aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 22 --cidr 0.0.0.0/0 >/dev/null   # NET-001
SG=$(make_sg rdp-ipv6);  aws ec2 authorize-security-group-ingress --group-id "$SG" \
  --ip-permissions 'IpProtocol=tcp,FromPort=3389,ToPort=3389,Ipv6Ranges=[{CidrIpv6=::/0}]' >/dev/null                             # NET-002
SG=$(make_sg all-open);  aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol -1 --cidr 0.0.0.0/0 >/dev/null             # NET-005
SG=$(make_sg mysql-open); aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 3306 --cidr 0.0.0.0/0 >/dev/null # NET-006
SG=$(make_sg https-private); aws ec2 authorize-security-group-ingress --group-id "$SG" --protocol tcp --port 443 --cidr 10.0.0.0/8 >/dev/null # PASS
PRIVATE_SG="$SG"

echo "== Test VPCs and network ACLs (no subnets, nothing attached)"
make_vpc() {
  aws ec2 create-vpc --cidr-block "$1" --tag-specifications "ResourceType=vpc,Tags=[{$TAG},{Key=Name,Value=$PREFIX-$2}]" \
    --query Vpc.VpcId --output text
}
VPC_NOFLOW=$(make_vpc 10.98.0.0/16 no-flow-logs)
VPC_FLOW=$(make_vpc 10.97.0.0/16 flow-logs)
record vpc_noflow "$VPC_NOFLOW"
record vpc_flow "$VPC_FLOW"
# Every new VPC gets a default NACL that allows everything (NET-003 FAIL) and a default SG with rules (NET-004 FAIL).
record nacl_open "$(aws ec2 describe-network-acls --filters "Name=vpc-id,Values=$VPC_NOFLOW" Name=default,Values=true \
  --query 'NetworkAcls[0].NetworkAclId' --output text)"
# A new custom NACL denies everything (NET-003 PASS).
record nacl_closed "$(aws ec2 create-network-acl --vpc-id "$VPC_NOFLOW" --query NetworkAcl.NetworkAclId --output text)"
# Rule order: lower-numbered DENY entries override a later ALLOW-all (NET-003 PASS, tests first-match logic).
NACL_ORDERED=$(aws ec2 create-network-acl --vpc-id "$VPC_NOFLOW" --query NetworkAcl.NetworkAclId --output text)
record nacl_ordered "$NACL_ORDERED"
for spec in 50:22 60:3389; do
  aws ec2 create-network-acl-entry --network-acl-id "$NACL_ORDERED" --ingress --rule-number "${spec%%:*}" --protocol tcp \
    --port-range "From=${spec##*:},To=${spec##*:}" --cidr-block 0.0.0.0/0 --rule-action deny
done
aws ec2 create-network-acl-entry --network-acl-id "$NACL_ORDERED" --ingress --rule-number 100 --protocol -1 \
  --cidr-block 0.0.0.0/0 --rule-action allow
# Flow log on one VPC only (NET-008 PASS / FAIL). No traffic flows, so there is no delivery cost.
aws ec2 create-flow-logs --resource-type VPC --resource-ids "$VPC_FLOW" --traffic-type REJECT \
  --log-destination-type s3 --log-destination "arn:aws:s3:::$LOG_BUCKET" >/dev/null

echo "== IAM"
DENY=arn:aws:iam::aws:policy/AWSDenyAll
# User with a directly attached policy (IAM-010) and two active keys (IAM-008).
# AWSDenyAll means the keys cannot do anything. Secrets are discarded.
aws iam create-user --user-name "$PREFIX-user" --tags "$TAG" >/dev/null
aws iam attach-user-policy --user-name "$PREFIX-user" --policy-arn "$DENY"
for _ in 1 2; do
  aws iam create-access-key --user-name "$PREFIX-user" --query AccessKey.AccessKeyId --output text >/dev/null
done
# Clean user: no direct policies, one fresh key (IAM-008, 009, 010 PASS). Permissions boundary denies everything.
aws iam create-user --user-name "$PREFIX-clean" --permissions-boundary "$DENY" --tags "$TAG" >/dev/null
aws iam create-access-key --user-name "$PREFIX-clean" --query AccessKey.AccessKeyId --output text >/dev/null
# Console user without MFA (IAM-006 FAIL). Random password, discarded; boundary denies everything.
aws iam create-user --user-name "$PREFIX-console" --permissions-boundary "$DENY" --tags "$TAG" >/dev/null
PASSWORD="Aa1!$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 28 || true)"
aws iam create-login-profile --user-name "$PREFIX-console" --password "$PASSWORD" >/dev/null
unset PASSWORD
# Customer managed "*:*" policy (IAM-011 FAIL) and a scoped one (PASS). The check only looks at
# attached policies, so attach them to a group that has no members.
aws iam create-group --group-name "$PREFIX-admin-group" >/dev/null
POLICY_ARN=$(aws iam create-policy --policy-name "$PREFIX-full-admin" --tags "$TAG" \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}' \
  --query Policy.Arn --output text)
aws iam attach-group-policy --group-name "$PREFIX-admin-group" --policy-arn "$POLICY_ARN"
SCOPED_ARN=$(aws iam create-policy --policy-name "$PREFIX-scoped" --tags "$TAG" \
  --policy-document '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"s3:*","Resource":"*"}]}' \
  --query Policy.Arn --output text)
aws iam attach-group-policy --group-name "$PREFIX-admin-group" --policy-arn "$SCOPED_ARN"
# Weak password policy (IAM-004, IAM-005). Do not overwrite a real one.
if aws iam get-account-password-policy >/dev/null 2>&1; then
  echo "   account already has a password policy; leaving it unchanged (set expected by hand in ground_truth.yaml)"
  record password_policy existing
else
  aws iam update-account-password-policy --minimum-password-length 8
  record password_policy seeded
fi

if [ "$WITH_PUBLIC" = 1 ]; then
  echo "== Public buckets (empty)"
  if [ "$(aws s3control get-public-access-block --account-id "$ACCOUNT" \
        --query 'PublicAccessBlockConfiguration.BlockPublicPolicy' --output text 2>/dev/null || echo False)" = "True" ]; then
    echo "Refusing --public: account-level Block Public Access is on. This script never changes it." >&2
    exit 1
  fi
  ACL_BUCKET="$PREFIX-public-acl-$ACCOUNT"
  POLICY_BUCKET="$PREFIX-public-policy-$ACCOUNT"
  make_bucket "$ACL_BUCKET"
  aws s3api delete-public-access-block --bucket "$ACL_BUCKET"
  aws s3api put-bucket-ownership-controls --bucket "$ACL_BUCKET" \
    --ownership-controls 'Rules=[{ObjectOwnership=BucketOwnerPreferred}]'
  aws s3api put-bucket-acl --bucket "$ACL_BUCKET" --acl public-read
  make_bucket "$POLICY_BUCKET"
  aws s3api delete-public-access-block --bucket "$POLICY_BUCKET"
  aws s3api put-bucket-policy --bucket "$POLICY_BUCKET" --policy "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [{\"Sid\": \"CloudSentryTestPublicRead\", \"Effect\": \"Allow\", \"Principal\": \"*\",
      \"Action\": \"s3:GetObject\", \"Resource\": \"arn:aws:s3:::$POLICY_BUCKET/*\"}]}"
fi

if [ "$WITH_TRAIL" = 1 ]; then
  echo "== CloudTrail"
  aws s3api put-bucket-policy --bucket "$LOG_BUCKET" --policy "{
    \"Version\": \"2012-10-17\",
    \"Statement\": [
      {\"Sid\": \"TrailAcl\", \"Effect\": \"Allow\", \"Principal\": {\"Service\": \"cloudtrail.amazonaws.com\"},
       \"Action\": \"s3:GetBucketAcl\", \"Resource\": \"arn:aws:s3:::$LOG_BUCKET\"},
      {\"Sid\": \"TrailWrite\", \"Effect\": \"Allow\", \"Principal\": {\"Service\": \"cloudtrail.amazonaws.com\"},
       \"Action\": \"s3:PutObject\", \"Resource\": \"arn:aws:s3:::$LOG_BUCKET/AWSLogs/$ACCOUNT/*\",
       \"Condition\": {\"StringEquals\": {\"s3:x-amz-acl\": \"bucket-owner-full-control\"}}},
      {\"Sid\": \"FlowLogAcl\", \"Effect\": \"Allow\", \"Principal\": {\"Service\": \"delivery.logs.amazonaws.com\"},
       \"Action\": \"s3:GetBucketAcl\", \"Resource\": \"arn:aws:s3:::$LOG_BUCKET\"},
      {\"Sid\": \"FlowLogWrite\", \"Effect\": \"Allow\", \"Principal\": {\"Service\": \"delivery.logs.amazonaws.com\"},
       \"Action\": \"s3:PutObject\", \"Resource\": \"arn:aws:s3:::$LOG_BUCKET/AWSLogs/$ACCOUNT/*\",
       \"Condition\": {\"StringEquals\": {\"s3:x-amz-acl\": \"bucket-owner-full-control\"}}}]}"
  # Multi-region and logging, validation off: LOG-001 PASS, LOG-002 FAIL.
  aws cloudtrail create-trail --name "$PREFIX-trail" --s3-bucket-name "$LOG_BUCKET" --is-multi-region-trail >/dev/null
  aws cloudtrail start-logging --name "$PREFIX-trail"
  # Never started, so it records nothing and costs nothing: LOG-002 PASS.
  aws cloudtrail create-trail --name "$PREFIX-trail-validated" --s3-bucket-name "$LOG_BUCKET" \
    --enable-log-file-validation >/dev/null
fi

if [ "$WITH_COMPUTE" = 1 ]; then
  echo "== EC2 and RDS (BILLED until teardown)"
  AMI=$(aws ssm get-parameter --name /aws/service/ami-amazon-linux-latest/al2023-ami-kernel-default-x86_64 \
    --query Parameter.Value --output text)
  launch() {
    aws ec2 run-instances --image-id "$AMI" --instance-type t3.micro --count 1 --security-group-ids "$PRIVATE_SG" \
      --metadata-options "HttpEndpoint=enabled,HttpTokens=$1" \
      --tag-specifications "ResourceType=instance,Tags=[{$TAG}]" \
      --query 'Instances[0].InstanceId' --output text
  }
  record instance_imdsv1 "$(launch optional)"
  record instance_imdsv2 "$(launch required)"
  make_db() {
    local password
    password="Aa1$(LC_ALL=C tr -dc 'A-Za-z0-9' </dev/urandom | head -c 24 || true)"
    aws rds create-db-instance --db-instance-identifier "$PREFIX-$1" --db-instance-class db.t3.micro --engine mysql \
      --allocated-storage 20 --master-username csadmin --master-user-password "$password" --no-multi-az \
      --backup-retention-period 0 --vpc-security-group-ids "$PRIVATE_SG" --tags "$TAG" "${@:2}" >/dev/null
  }
  make_db db-exposed --publicly-accessible --no-storage-encrypted
  make_db db-private --no-publicly-accessible --storage-encrypted
fi

echo "Done. Resource IDs for the evaluator: $SEEDED"
echo "Scan with the READ-ONLY profile, not this one. Then run teardown.sh."
