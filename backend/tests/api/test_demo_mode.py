"""Demo mode: start-up, safety guards and labelling of simulated results."""

from __future__ import annotations

import boto3
import pytest
from botocore.exceptions import ClientError
from fastapi.testclient import TestClient
from moto import mock_aws
from reportlab import rl_config

from cloudsentry.__main__ import main
from cloudsentry.api.app import create_app
from cloudsentry.aws.session import ReadOnlyViolation
from cloudsentry.config import Settings
from cloudsentry.demo import DEMO_ACCOUNTS, DemoProvider, EmulatorRequired, require_emulator, seed_account, start_demo
from cloudsentry.reports import DEMO_NOTICE

REGION = "us-east-1"


# ── safety ───────────────────────────────────────────────────────────────────
class _StubSts:
    def __init__(self, arn=None, error=None):
        self.arn, self.error = arn, error

    def get_caller_identity(self):
        if self.error:
            raise self.error
        return {"Arn": self.arn, "Account": "999999999999"}


def test_seeding_refuses_a_real_aws_identity(monkeypatch):
    # A real account answers with its own ARN: no resources may be created.
    monkeypatch.setattr(boto3, "client", lambda *a, **k: _StubSts(arn="arn:aws:iam::999999999999:user/admin"))
    with pytest.raises(EmulatorRequired):
        seed_account("999999999999")


def test_seeding_refuses_when_identity_cannot_be_checked(monkeypatch):
    error = ClientError({"Error": {"Code": "InvalidClientTokenId", "Message": "bad"}}, "GetCallerIdentity")
    monkeypatch.setattr(boto3, "client", lambda *a, **k: _StubSts(error=error))
    with pytest.raises(EmulatorRequired):
        require_emulator()


def test_demo_sessions_keep_the_read_only_guard():
    with mock_aws():
        provider = DemoProvider()
        for profile in DEMO_ACCOUNTS:
            with pytest.raises(ReadOnlyViolation):
                provider.create_session(profile).client("s3", region_name=REGION).create_bucket(Bucket="x")


def test_demo_profiles_map_to_distinct_accounts():
    with mock_aws():
        provider = DemoProvider()
        ids = {provider.create_session(p).client("sts", region_name=REGION).get_caller_identity()["Account"]
               for p in DEMO_ACCOUNTS}
    assert ids == {a.account_id for a in DEMO_ACCOUNTS.values()}
    assert provider.available_profiles() == sorted(DEMO_ACCOUNTS)
    assert provider.available_regions() == [REGION]


def test_unknown_command_line_option_is_rejected():
    with pytest.raises(SystemExit):
        main(["--unknown"])


# ── labelling ────────────────────────────────────────────────────────────────
@pytest.fixture
def scanned(tmp_path, monkeypatch):
    """A real start_demo() run: emulator, four seeded accounts, demo settings."""
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    settings, provider = start_demo(tmp_path / "demo")
    try:
        with TestClient(create_app(settings, provider), base_url="http://127.0.0.1") as client:
            account = client.post("/api/accounts", json={
                "display_name": "Retail shop", "profile_name": "demo-retail-shop", "default_regions": [REGION]})
            assert account.status_code == 201, account.text
            scan = client.post("/api/scans", json={"account_id": account.json()["id"]}).json()
            yield client, settings, scan["id"]
    finally:
        provider.emulator.stop()


def test_start_demo_uses_its_own_data_folder(scanned, tmp_path):
    _, settings, _ = scanned
    assert settings.demo is True
    assert settings.data_dir == tmp_path / "demo"
    assert (tmp_path / "demo" / "cloudsentry-demo.db").exists()


def test_health_reports_demo_mode(scanned):
    client, _, _ = scanned
    assert client.get("/api/health").json()["demo"] is True


def test_demo_scan_finds_the_seeded_issues(scanned):
    client, _, scan_id = scanned
    scan = client.get(f"/api/scans/{scan_id}").json()
    fails = {r["check_id"] for r in client.get(f"/api/scans/{scan_id}/results", params={"status": "FAIL"}).json()}
    assert scan["status"] == "completed" and scan["count_error"] == 0
    assert fails == {"CS-S3-001", "CS-S3-002", "CS-S3-003", "CS-IAM-006", "CS-NET-001", "CS-LOG-001"}


def test_demo_reports_are_labelled_as_simulated(scanned):
    client, _, scan_id = scanned
    assert b"DEMO DATA" in client.get(f"/api/scans/{scan_id}/report.pdf").content
    assert DEMO_NOTICE in client.get(f"/api/scans/{scan_id}/report").text


def test_normal_mode_has_no_demo_label(tmp_path, monkeypatch):
    monkeypatch.setattr(rl_config, "pageCompression", 0)
    from tests.integration.test_scenarios import FakeProvider
    with mock_aws():
        settings = Settings(data_dir=tmp_path, database_url=f"sqlite:///{(tmp_path / 't.db').as_posix()}",
                            cors_origins=("http://localhost:5173",))
        with TestClient(create_app(settings, FakeProvider()), base_url="http://127.0.0.1") as client:
            assert client.get("/api/health").json()["demo"] is False
            account = client.post("/api/accounts", json={
                "display_name": "Real", "profile_name": "sandbox", "default_regions": [REGION]}).json()
            scan_id = client.post("/api/scans", json={"account_id": account["id"]}).json()["id"]
            assert b"DEMO DATA" not in client.get(f"/api/scans/{scan_id}/report.pdf").content
            assert "DEMO DATA" not in client.get(f"/api/scans/{scan_id}/report").text
