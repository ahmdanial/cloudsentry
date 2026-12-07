"""PDF report endpoint: availability, headers, untrusted-text safety and account ID redaction,
plus the API's protection against cross-site form posts."""

from __future__ import annotations

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws
from reportlab import rl_config

from cloudsentry.api.app import create_app
from cloudsentry.config import Settings
from cloudsentry.db.models import CheckResultRecord, Scan
from tests.api.test_reports_and_risk import REGION, FakeProvider


@pytest.fixture
def client(tmp_path, monkeypatch):
    monkeypatch.setattr(rl_config, "pageCompression", 0)  # keep text searchable in the raw PDF
    with mock_aws():
        boto3.client("s3", region_name=REGION).create_bucket(Bucket="pdf-test-bucket")
        settings = Settings(data_dir=tmp_path, database_url=f"sqlite:///{(tmp_path / 't.db').as_posix()}",
                            cors_origins=("http://localhost:5173",))
        with TestClient(create_app(settings, FakeProvider()), base_url="http://127.0.0.1") as c:
            yield c


@pytest.fixture
def scan(client):
    account = client.post("/api/accounts", json={
        "display_name": "Sandbox", "profile_name": "sandbox", "default_regions": [REGION]}).json()
    scan_id = client.post("/api/scans", json={"account_id": account["id"]}).json()["id"]
    return {"id": scan_id, "account_id": account["id"], "aws_account_id": account["aws_account_id"]}


def test_pdf_is_downloadable_with_safe_headers(client, scan):
    response = client.get(f"/api/scans/{scan['id']}/report.pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    assert response.headers["content-disposition"] == f'attachment; filename="cloudsentry-scan-{scan["id"]}.pdf"'
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.content.startswith(b"%PDF-") and response.content.rstrip().endswith(b"%%EOF")


def test_pdf_redacts_account_id(client, scan):
    pdf = client.get(f"/api/scans/{scan['id']}/report.pdf").content
    assert scan["aws_account_id"].encode() not in pdf
    assert b"[account-id]" in pdf  # resource ARNs keep their shape, without the account ID


def test_pdf_escapes_markup_in_untrusted_text(client, scan):
    # ReportLab paragraphs parse XML-like markup. A resource-controlled string must be shown as text,
    # not interpreted (unescaped, this would raise a parse error or inject formatting).
    with client.app.state.session_factory() as db:
        db.add(CheckResultRecord(scan_id=scan["id"], check_id="CS-S3-007", status="FAIL", severity="Low",
                                 region=REGION, resource_type="AWS::S3::Bucket",
                                 resource_id="<font size=60>evil</font>&<b>", message="<para>x", evidence={}))
        db.commit()
    response = client.get(f"/api/scans/{scan['id']}/report.pdf")
    assert response.status_code == 200
    # Escaped, the tags are drawn as literal text; interpreted, they would vanish and change the font.
    assert b"<font size=60>evil</font>&<b>" in response.content
    assert b"/F1 60 Tf" not in response.content and b"/F2 60 Tf" not in response.content


def test_pdf_refused_for_unfinished_scan(client, scan):
    with client.app.state.session_factory() as db:
        db.get(Scan, scan["id"]).status = "running"
        db.commit()
    assert client.get(f"/api/scans/{scan['id']}/report.pdf").status_code == 409


def test_pdf_for_unknown_scan_is_404(client):
    assert client.get("/api/scans/999/report.pdf").status_code == 404


def test_cross_site_form_post_cannot_start_a_scan(client, scan):
    # A malicious page can send a "simple" cross-origin POST (text/plain, no preflight). The API must not
    # parse it as JSON, so it cannot trigger scans or create records on the user's behalf.
    response = client.post("/api/scans", content=f'{{"account_id": {scan["account_id"]}}}',
                           headers={"Content-Type": "text/plain", "Origin": "https://evil.example"})
    assert response.status_code == 422
    assert len(client.get("/api/scans").json()) == 1


def test_cors_rejects_foreign_origin_preflight(client):
    response = client.options("/api/scans", headers={
        "Origin": "https://evil.example", "Access-Control-Request-Method": "POST",
        "Access-Control-Request-Headers": "content-type"})
    assert "access-control-allow-origin" not in response.headers
