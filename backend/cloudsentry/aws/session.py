"""Read-only AWS session handling.

Security design:
- Credentials are resolved by boto3 from a named local profile (SSO, role or
  shared credentials file). CloudSentry never receives, stores or logs keys.
- Every session gets a botocore ``before-call`` hook that blocks any API
  operation that is not read-only. This is defence in depth: even if the
  profile has write permissions, CloudSentry cannot change the account.
"""

from __future__ import annotations

from dataclasses import dataclass

import boto3
from botocore.config import Config
from botocore.exceptions import BotoCoreError, ClientError, ProfileNotFound

READ_ONLY_PREFIXES = ("Describe", "Get", "List")
# GenerateCredentialReport only builds the IAM credential report for reading;
# it is part of the AWS managed SecurityAudit policy.
READ_ONLY_EXCEPTIONS = frozenset({"GenerateCredentialReport"})

CLIENT_CONFIG = Config(
    retries={"mode": "adaptive", "max_attempts": 10},
    connect_timeout=5,
    read_timeout=30,
    user_agent_extra="CloudSentry/0.1",
)


class ReadOnlyViolation(RuntimeError):
    """Raised when code attempts a non-read-only AWS operation."""


class AwsConnectionError(RuntimeError):
    """Raised when a profile cannot be loaded or the identity cannot be verified."""


@dataclass(frozen=True)
class CallerIdentity:
    account_id: str
    arn: str


def is_read_only_operation(operation_name: str) -> bool:
    return operation_name.startswith(READ_ONLY_PREFIXES) or operation_name in READ_ONLY_EXCEPTIONS


def _block_mutating_calls(model, **_kwargs) -> None:
    if not is_read_only_operation(model.name):
        raise ReadOnlyViolation(f"Blocked non-read-only AWS operation: {model.name}")


def create_session(profile_name: str | None, region_name: str | None = None) -> boto3.Session:
    """Create a boto3 session for ``profile_name`` with the read-only guard installed.

    The guard must be registered before any client is created, because clients
    copy the session's event handlers at creation time.
    """
    try:
        session = boto3.Session(profile_name=profile_name, region_name=region_name)
    except ProfileNotFound as exc:
        raise AwsConnectionError(f"AWS profile '{profile_name}' was not found") from exc
    session.events.register("before-call", _block_mutating_calls)
    return session


def verify_identity(session: boto3.Session) -> CallerIdentity:
    region = session.region_name or "us-east-1"
    try:
        response = session.client("sts", region_name=region, config=CLIENT_CONFIG).get_caller_identity()
    except (ClientError, BotoCoreError) as exc:
        raise AwsConnectionError(f"Could not verify AWS identity: {exc}") from exc
    return CallerIdentity(account_id=response["Account"], arn=response["Arn"])


def available_profiles() -> list[str]:
    return sorted(boto3.Session().available_profiles)


def available_regions() -> list[str]:
    # Reads botocore's bundled endpoint data; no credentials or network needed.
    return sorted(boto3.Session().get_available_regions("ec2"))


class AwsProvider:
    """Indirection over AWS access so the API can be tested with a fake provider."""

    def available_profiles(self) -> list[str]:
        return available_profiles()

    def available_regions(self) -> list[str]:
        return available_regions()

    def create_session(self, profile_name: str) -> boto3.Session:
        return create_session(profile_name)
