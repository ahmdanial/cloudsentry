"""Test isolation: tests must never reach a real AWS account or real profile."""

from __future__ import annotations

import pytest


@pytest.fixture(autouse=True)
def isolated_aws_env(monkeypatch, tmp_path):
    monkeypatch.setenv("AWS_ACCESS_KEY_ID", "testing")
    monkeypatch.setenv("AWS_SECRET_ACCESS_KEY", "testing")
    monkeypatch.setenv("AWS_SESSION_TOKEN", "testing")
    monkeypatch.setenv("AWS_DEFAULT_REGION", "us-east-1")
    monkeypatch.setenv("AWS_CONFIG_FILE", str(tmp_path / "no-config"))
    monkeypatch.setenv("AWS_SHARED_CREDENTIALS_FILE", str(tmp_path / "no-credentials"))
    monkeypatch.delenv("AWS_PROFILE", raising=False)
    # Credential report polling waits between attempts; no need in tests.
    monkeypatch.setattr("cloudsentry.collectors.iam.REPORT_POLL_SECONDS", 0)
