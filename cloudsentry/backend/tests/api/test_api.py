"""API tests using a fake AWS provider backed by moto."""

from __future__ import annotations

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from cloudsentry.aws.session import AwsProvider, create_session
from cloudsentry.config import Settings

REGION = "us-east-1"


class FakeProvider(AwsProvider):
    def available_profiles(self) -> list[str]:
        return ["sandbox"]

    def create_session(self, profile_name: str) -> boto3.Session:
        assert profile_name == "sandbox"
        return create_session(None, REGION)  # moto-backed, with the read-only guard


@pytest.fixture
def client(tmp_path):
    with mock_aws():
        boto3.client("s3", region_name=REGION).create_bucket(Bucket="api-test-bucket")
        settings = Settings(data_dir=tmp_path, database_url=f"sqlite:///{(tmp_path / 't.db').as_posix()}",
                            cors_origins=("http://localhost:5173",))
        from cloudsentry.api.app import create_app
        with TestClient(create_app(settings, FakeProvider()), base_url="http://127.0.0.1") as c:
            yield c


def _register(client) -> dict:
    response = client.post("/api/accounts", json={
        "display_name": "Sandbox", "profile_name": "sandbox", "default_regions": [REGION]})
    assert response.status_code == 201, response.text
    return response.json()


def test_health(client):
    assert client.get("/api/health").json()["status"] == "ok"


def test_account_rejects_unknown_profile(client):
    response = client.post("/api/accounts", json={
        "display_name": "x", "profile_name": "not-a-profile", "default_regions": [REGION]})
    assert response.status_code == 422


def test_account_rejects_credentials_in_body(client):
    response = client.post("/api/accounts", json={
        "display_name": "x", "profile_name": "sandbox", "default_regions": [REGION],
        "aws_secret_access_key": "should-never-be-accepted"})
    assert response.status_code == 422


def test_account_rejects_unknown_region(client):
    response = client.post("/api/accounts", json={
        "display_name": "x", "profile_name": "sandbox", "default_regions": ["mars-north-1"]})
    assert response.status_code == 422


def test_account_stores_verified_account_id(client):
    account = _register(client)
    assert account["aws_account_id"] == boto3.client("sts").get_caller_identity()["Account"]
    assert "secret" not in str(account).lower()


def test_full_scan_flow(client):
    account = _register(client)
    response = client.post("/api/scans", json={"account_id": account["id"]})
    assert response.status_code == 202
    scan_id = response.json()["id"]

    # TestClient runs background tasks before returning, so the scan is finished here.
    scan = client.get(f"/api/scans/{scan_id}").json()
    assert scan["status"] in ("completed", "partial"), scan
    assert scan["progress"] == 100
    assert scan["count_fail"] > 0
    assert scan["posture_score"] is not None

    fails = client.get(f"/api/scans/{scan_id}/results", params={"status": "FAIL"}).json()
    assert fails and all(r["status"] == "FAIL" and r["severity"] for r in fails)
    bucket = client.get(f"/api/scans/{scan_id}/results", params={"check_id": "CS-S3-002"}).json()
    assert [r["resource_id"] for r in bucket] == ["arn:aws:s3:::api-test-bucket"]


def test_results_reject_invalid_filter(client):
    account = _register(client)
    scan_id = client.post("/api/scans", json={"account_id": account["id"]}).json()["id"]
    assert client.get(f"/api/scans/{scan_id}/results", params={"severity": "Extreme"}).status_code == 422
    assert client.get(f"/api/scans/{scan_id}/results", params={"status": "MAYBE"}).status_code == 422


def test_checks_endpoint_exposes_mappings(client):
    checks = {c["id"]: c for c in client.get("/api/checks").json()}
    assert checks["CS-S3-003"]["cis_extension"] is True
    assert any(m["framework"] == "CIS_AWS_3.0.0" and m["control_id"] == "5.2"
               for m in checks["CS-NET-001"]["mappings"])


def test_cors_allows_only_configured_origin(client):
    ok = client.options("/api/health", headers={"Origin": "http://localhost:5173",
                                                "Access-Control-Request-Method": "GET"})
    bad = client.options("/api/health", headers={"Origin": "https://evil.example",
                                                 "Access-Control-Request-Method": "GET"})
    assert ok.headers.get("access-control-allow-origin") == "http://localhost:5173"
    assert "access-control-allow-origin" not in bad.headers


def _finished_scan(client) -> int:
    account = _register(client)
    return client.post("/api/scans", json={"account_id": account["id"]}).json()["id"]


def test_compliance_endpoint_reports_coverage_with_disclaimer(client):
    scan_id = _finished_scan(client)
    response = client.get(f"/api/scans/{scan_id}/compliance")
    assert response.status_code == 200
    body = response.json()
    assert "not a certification" in body["disclaimer"]
    assert {f["framework"] for f in body["frameworks"]} == {"CIS_AWS_3.0.0", "NIST_CSF_2.0", "ISO27001_2022"}

    cis = next(f for f in body["frameworks"] if f["framework"] == "CIS_AWS_3.0.0")
    assert sum(cis["summary"].values()) == len(cis["controls"])
    # The moto bucket has no bucket-level BPA, so CIS 2.1.4 (mapped by CS-S3-001/002) cannot pass.
    control = next(c for c in cis["controls"] if c["control_id"] == "2.1.4")
    assert control["status"] == "Failed"
    # Controls with no CloudSentry check are reported as such, never as passed.
    assert all(c["checks"] for c in cis["controls"] if c["status"] != "Not assessed")


def test_summary_endpoint_matches_scan_counts(client):
    scan_id = _finished_scan(client)
    scan = client.get(f"/api/scans/{scan_id}").json()
    summary = client.get(f"/api/scans/{scan_id}/summary").json()
    assert summary["counts"]["FAIL"] == scan["count_fail"]
    assert sum(summary["open_findings_by_severity"].values()) == scan["count_fail"]  # nothing accepted yet
    assert summary["adjusted_posture_score"] == scan["posture_score"]


def test_compliance_unknown_scan_is_404(client):
    assert client.get("/api/scans/999/compliance").status_code == 404
