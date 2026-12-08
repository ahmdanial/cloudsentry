#!/usr/bin/env bash
# Remove everything scripts/sandbox/seed.sh created, in any tier. Safe to run more than once.
#
# Usage:  scripts/sandbox/teardown.sh <expected-account-id> [profile] [region]
set -uo pipefail

EXPECTED_ACCOUNT="${1:?usage: teardown.sh <expected-account-id> [profile] [region]}"
export AWS_PROFILE="${2:-cloudsentry-admin}"
export AWS_REGION="${3:-ap-southeast-1}"
export AWS_PAGER=""
export MSYS_NO_PATHCONV=1

aws() { command aws "$@" | tr -d '\r'; }

ACCOUNT=$(aws sts get-caller-identity --query Account --output text) || exit 1
if [ "$ACCOUNT" != "$EXPECTED_ACCOUNT" ]; then
  echo "Refusing: profile $AWS_PROFILE is account $ACCOUNT, expected $EXPECTED_ACCOUNT" >&2
  exit 1
fi

PREFIX=cloudsentry-test

echo "== EC2 instances"
IDS=$(aws ec2 describe-instances --filters "Name=tag:Project,Values=$PREFIX" \
        Name=instance-state-name,Values=pending,running,stopping,stopped \
        --query 'Reservations[].Instances[].InstanceId' --output text 2>/dev/null)
if [ -n "$IDS" ]; then
  aws ec2 terminate-instances --instance-ids $IDS >/dev/null && echo "   terminating $IDS"
  aws ec2 wait instance-terminated --instance-ids $IDS
fi

echo "== RDS instances"
for db in "$PREFIX-db-exposed" "$PREFIX-db-private"; do
  if aws rds delete-db-instance --db-instance-identifier "$db" --skip-final-snapshot --delete-automated-backups >/dev/null 2>&1; then
    echo "   deleting $db"
    aws rds wait db-instance-deleted --db-instance-identifier "$db"
  fi
done

echo "== CloudTrail"
for t in "$PREFIX-trail" "$PREFIX-trail-validated"; do
  aws cloudtrail delete-trail --name "$t" 2>/dev/null && echo "   deleted $t"
done

echo "== S3"
for b in bad good logs public-acl public-policy; do
  aws s3 rb "s3://$PREFIX-$b-$ACCOUNT" --force 2>/dev/null && echo "   deleted $PREFIX-$b-$ACCOUNT"
done

echo "== Security groups"
for id in $(aws ec2 describe-security-groups --filters "Name=group-name,Values=$PREFIX-*" \
              --query 'SecurityGroups[].GroupId' --output text); do
  aws ec2 delete-security-group --group-id "$id" && echo "   deleted $id"
done

echo "== Test VPCs"
for vpc in $(aws ec2 describe-vpcs --filters "Name=tag:Project,Values=$PREFIX" --query 'Vpcs[].VpcId' --output text); do
  for fl in $(aws ec2 describe-flow-logs --filter "Name=resource-id,Values=$vpc" --query 'FlowLogs[].FlowLogId' --output text); do
    aws ec2 delete-flow-logs --flow-log-ids "$fl" >/dev/null
  done
  for acl in $(aws ec2 describe-network-acls --filters "Name=vpc-id,Values=$vpc" Name=default,Values=false \
                 --query 'NetworkAcls[].NetworkAclId' --output text); do
    aws ec2 delete-network-acl --network-acl-id "$acl"
  done
  aws ec2 delete-vpc --vpc-id "$vpc" && echo "   deleted $vpc"
done

echo "== IAM"
DENY=arn:aws:iam::aws:policy/AWSDenyAll
for USER in "$PREFIX-user" "$PREFIX-clean" "$PREFIX-console"; do
  for k in $(aws iam list-access-keys --user-name "$USER" --query 'AccessKeyMetadata[].AccessKeyId' --output text 2>/dev/null); do
    aws iam delete-access-key --user-name "$USER" --access-key-id "$k"
  done
  aws iam delete-login-profile --user-name "$USER" 2>/dev/null
  aws iam detach-user-policy --user-name "$USER" --policy-arn "$DENY" 2>/dev/null
  aws iam delete-user-permissions-boundary --user-name "$USER" 2>/dev/null
  aws iam delete-user --user-name "$USER" 2>/dev/null && echo "   deleted user $USER"
done

for name in full-admin scoped; do
  POLICY_ARN="arn:aws:iam::$ACCOUNT:policy/$PREFIX-$name"
  aws iam detach-group-policy --group-name "$PREFIX-admin-group" --policy-arn "$POLICY_ARN" 2>/dev/null
  aws iam delete-policy --policy-arn "$POLICY_ARN" 2>/dev/null && echo "   deleted policy $name"
done
aws iam delete-group --group-name "$PREFIX-admin-group" 2>/dev/null && echo "   deleted group"

# Only remove the password policy if it is still the weak one seed.sh set.
if [ "$(aws iam get-account-password-policy --query PasswordPolicy.MinimumPasswordLength --output text 2>/dev/null)" = "8" ]; then
  aws iam delete-account-password-policy && echo "   deleted password policy"
fi

rm -f "$(dirname "$0")/seeded-resources.txt"
echo "Teardown finished."
