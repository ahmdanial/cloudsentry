"""Reports, risk acceptance, error causes and API exposure controls."""

from __future__ import annotations

import hashlib

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws

from cloudsentry.api.app import create_app
from cloudsentry.aws.session import AwsProvider, create_session
from cloudsentry.catalogue import load_catalogue
from cloudsentry.config import Settings
from cloudsentry.db.models import Scan, ScanErrorRecord
from cloudsentry.evaluation import reconcile_report
from cloudsentry.summary import classify_scan_error

REGION = "us-east-1"
XSS_BUCKET_MESSAGE = "<script>alert(1)</script>"


class FakeProvider(AwsProvider):
    def available_profiles(self) -> list[str]:
        return ["sandbox"]

    def create_session(self, profile_name: str) -> boto3.Session:
        return create_session(None, REGION)


@pytest.fixture
def client(tmp_path):
    with mock_aws():
        boto3.client("s3", region_name=REGION).create_bucket(Bucket="report-test-bucket")
        settings = Settings(data_dir=tmp_path, database_url=f"sqlite:///{(tmp_path / 't.db').as_posix()}",
                            cors_origins=("http://localhost:5173",))
        with TestClient(create_app(settings, FakeProvider()), base_url="http://127.0.0.1") as c:
            yield c


@pytest.fixture
def scan(client):
    account = client.post("/api/accounts", json={
        "display_name": "Sandbox", "profile_name": "sandbox", "default_regions": [REGION]}).json()
    scan_id = client.post("/api/scans", json={"account_id": account["id"]}).json()["id"]
    return {"id": scan_id, "account_id": account["id"]}


def _fails(client, scan_id):
    return client.get(f"/api/scans/{scan_id}/results", params={"status": "FAIL"}).json()


# ── reports ──────────────────────────────────────────────────────────────────

def test_report_is_generated_downloaded_and_hash_matches(client, scan):
    created = client.post(f"/api/scans/{scan['id']}/reports")
    assert created.status_code == 201
    report = created.json()
    download = client.get(f"/api/reports/{report['id']}/download")
    assert download.status_code == 200
    assert hashlib.sha256(download.content).hexdigest() == report["sha256"]
    assert "attachment" in download.headers["content-disposition"]
    assert [r["id"] for r in client.get(f"/api/scans/{scan['id']}/reports").json()] == [report["id"]]


def test_report_reconciles_with_database(client, scan):
    results = client.get(f"/api/scans/{scan['id']}/results", params={"limit": 2000}).json()
    detail = client.get(f"/api/scans/{scan['id']}").json()
    html = client.get(f"/api/scans/{scan['id']}/report").text
    counts = {"PASS": detail["count_pass"], "FAIL": detail["count_fail"]}
    assert reconcile_report(html, results, counts) == []


def test_report_carries_disclaimer_scope_and_limitations(client, scan):
    html = client.get(f"/api/scans/{scan['id']}/report").text
    assert "not a certification" in html
    assert "No configuration was changed" in html
    assert "Limitations" in html
    assert "report-test-bucket" in html


def test_report_is_served_with_restrictive_headers(client, scan):
    response = client.get(f"/api/scans/{scan['id']}/report")
    assert "default-src 'none'" in response.headers["content-security-policy"]
    assert response.headers["x-content-type-options"] == "nosniff"


def test_report_escapes_untrusted_resource_text(client, scan):
    with client.app.state.session_factory() as db:
        db.add(ScanErrorRecord(scan_id=scan["id"], service="s3", region=REGION, api_call="s3:GetBucketAcl",
                               error_code="AccessDenied", message=XSS_BUCKET_MESSAGE))
        db.commit()
    html = client.get(f"/api/scans/{scan['id']}/report").text
    assert XSS_BUCKET_MESSAGE not in html
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html


def test_report_refused_for_unfinished_scan(client, scan):
    with client.app.state.session_factory() as db:
        db.get(Scan, scan["id"]).status = "failed"
        db.commit()
    assert client.post(f"/api/scans/{scan['id']}/reports").status_code == 409
    assert client.get(f"/api/scans/{scan['id']}/report").status_code == 409


def test_unknown_report_is_404(client):
    assert client.get("/api/reports/999/download").status_code == 404


# ── risk acceptance ──────────────────────────────────────────────────────────

def _accept(client, scan, finding, **extra):
    return client.post("/api/risk-acceptances", json={
        "account_id": scan["account_id"], "check_id": finding["check_id"], "resource_id": finding["resource_id"],
        "justification": "Documented business decision", "accepted_by": "Owner", **extra})


def test_acceptance_changes_adjusted_score_only_and_stays_fail(client, scan):
    finding = _fails(client, scan["id"])[0]
    before = client.get(f"/api/scans/{scan['id']}/summary").json()
    created = _accept(client, scan, finding)
    assert created.status_code == 201
    after = client.get(f"/api/scans/{scan['id']}/summary").json()

    assert after["posture_score"] == before["posture_score"]
    assert after["adjusted_posture_score"] > before["adjusted_posture_score"]
    assert after["accepted_findings"] == 1
    assert after["counts"]["FAIL"] == before["counts"]["FAIL"]

    rows = _fails(client, scan["id"])
    assert next(r for r in rows if r["id"] == finding["id"])["accepted"] is True
    # Compliance is about configuration: acceptance does not turn a control green.
    compliance = client.get(f"/api/scans/{scan['id']}/compliance").json()
    statuses = [ch["status"] for f in compliance["frameworks"] for c in f["controls"] for ch in c["checks"]
                if ch["check_id"] == finding["check_id"]]
    assert statuses and all(s == "FAIL" for s in statuses)

    # Revoking restores the original figures.
    assert client.delete(f"/api/risk-acceptances/{created.json()['id']}").status_code == 204
    restored = client.get(f"/api/scans/{scan['id']}/summary").json()
    assert restored["adjusted_posture_score"] == before["adjusted_posture_score"]


def test_acceptance_carries_over_to_later_scans(client, scan):
    finding = _fails(client, scan["id"])[0]
    assert _accept(client, scan, finding).status_code == 201
    later = client.post("/api/scans", json={"account_id": scan["account_id"]}).json()["id"]
    assert later != scan["id"]
    same = [r for r in _fails(client, later)
            if r["check_id"] == finding["check_id"] and r["resource_id"] == finding["resource_id"]]
    assert same and all(r["accepted"] for r in same)


def test_report_lists_accepted_findings_with_a_tag(client, scan):
    finding = _fails(client, scan["id"])[0]
    assert "Risk accepted</span>" not in client.get(f"/api/scans/{scan['id']}/report").text
    assert _accept(client, scan, finding).status_code == 201
    assert "Risk accepted</span>" in client.get(f"/api/scans/{scan['id']}/report").text


def test_expired_acceptance_no_longer_applies(client, scan):
    finding = _fails(client, scan["id"])[0]
    assert _accept(client, scan, finding, expires_at="2020-01-01T00:00:00Z").status_code == 201
    assert client.get(f"/api/scans/{scan['id']}/summary").json()["accepted_findings"] == 0


def test_duplicate_acceptance_conflicts(client, scan):
    finding = _fails(client, scan["id"])[0]
    assert _accept(client, scan, finding).status_code == 201
    assert _accept(client, scan, finding).status_code == 409


def test_acceptance_requires_real_justification_and_known_check(client, scan):
    finding = _fails(client, scan["id"])[0]
    assert client.post("/api/risk-acceptances", json={
        "account_id": scan["account_id"], "check_id": finding["check_id"], "resource_id": finding["resource_id"],
        "justification": "ok", "accepted_by": "Owner"}).status_code == 422
    assert client.post("/api/risk-acceptances", json={
        "account_id": scan["account_id"], "check_id": "CS-NOPE-999", "resource_id": "x",
        "justification": "A long enough reason", "accepted_by": "Owner"}).status_code == 422


# ── remediation completeness ─────────────────────────────────────────────────

def test_every_check_gives_actionable_remediation():
    for meta in load_catalogue().checks.values():
        assert len(meta.remediation_text) >= 30, meta.id
        assert meta.references and all(r.startswith("https://docs.aws.amazon.com/") for r in meta.references), meta.id
        assert meta.rationale, meta.id


def test_remediation_cli_never_contains_a_real_identifier():
    # Commands are templates: the user substitutes placeholders such as <BUCKET>.
    for meta in load_catalogue().checks.values():
        cli = meta.remediation_cli or ""
        assert "AKIA" not in cli, meta.id
        assert not any(ch.isdigit() and len(ch) == 12 for ch in cli.split()), meta.id


# ── error causes ─────────────────────────────────────────────────────────────

@pytest.mark.parametrize("code, message, cause", [
    ("AccessDenied", "is not authorized with an explicit deny in a service control policy: arn", "organization policy"),
    ("UnauthorizedOperation", "with an explicit deny in a service control policy", "organization policy"),
    ("AccessDenied", "with an explicit deny in a permissions boundary", "permissions boundary"),
    ("AccessDenied", "User is not authorized to perform s3:GetBucketAcl", "Missing read permission"),
    ("UnauthorizedOperation", "You are not authorized to perform this operation.", "Missing read permission"),
    ("OptInRequired", "You are not subscribed to this service", "not enabled"),
    ("AuthFailure", "AWS was not able to validate the provided access credentials", "Credentials"),
    ("ExpiredToken", "The security token included in the request is expired", "Credentials"),
    ("EndpointConnectionError", "Could not connect to the endpoint URL", "Network"),
    ("InternalError", "Something else", "AWS API error"),
])
def test_scan_error_causes(code, message, cause):
    assert cause in classify_scan_error(code, message)["cause"]


def test_scp_guidance_does_not_suggest_adding_iam_permissions():
    guidance = classify_scan_error("AccessDenied", "explicit deny in a service control policy")["guidance"]
    assert "cannot fix" in guidance
    assert "SecurityAudit" not in guidance


def test_errors_endpoint_includes_cause(client, scan):
    with client.app.state.session_factory() as db:
        db.add(ScanErrorRecord(scan_id=scan["id"], service="ec2", region=REGION, api_call="ec2:DescribeVpcs",
                               error_code="UnauthorizedOperation",
                               message="explicit deny in a service control policy"))
        db.commit()
    errors = client.get(f"/api/scans/{scan['id']}/errors").json()
    assert any("organization policy" in e["cause"] and e["guidance"] for e in errors)


# ── exposure controls ────────────────────────────────────────────────────────

def test_dns_rebinding_host_is_rejected(client):
    assert client.get("/api/health", headers={"Host": "attacker.example"}).status_code == 400


@pytest.mark.parametrize("host", ["127.0.0.1:8000", "localhost:5173"])
def test_local_hosts_are_accepted(client, host):
    assert client.get("/api/health", headers={"Host": host}).status_code == 200
