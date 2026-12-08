"""End-to-end scenarios A, B and C from the FYP report (section 4.3.5), run through the
real API: account registration -> background scan -> SQLite storage -> summary,
compliance scores and PDF report.

AWS is emulated with moto. Two emulator limits are handled explicitly:
- moto hard-codes root MFA as disabled (``_account_mfa_enabled = 0``) and offers no
  API to enable it, so every scenario sets that flag to 1 directly in the emulator,
  as a real account with root MFA would report. Root MFA is not one of the scenario
  variables, so this keeps each scenario's expected findings exactly the seeded ones.
- moto's credential report has no ``<root_account>`` row, so CS-IAM-003 (root used in
  the last 90 days) is NOT_APPLICABLE here. It is covered by unit tests instead.

Each scenario starts from the same hardened baseline and then introduces only the
misconfigurations the scenario names. The tests assert the exact set of failed checks,
so a false positive anywhere in the 32 checks fails the test.
"""

from __future__ import annotations

import boto3
import pytest
from fastapi.testclient import TestClient
from moto import mock_aws
from moto.iam.models import iam_backends
from reportlab import rl_config

from cloudsentry.api.app import create_app
from cloudsentry.aws.session import AwsProvider, create_session
from cloudsentry.config import Settings
from cloudsentry.demo import seed_account

REGION = "us-east-1"


class FakeProvider(AwsProvider):
    def available_profiles(self) -> list[str]:
        return ["sandbox"]

    def create_session(self, profile_name: str) -> boto3.Session:
        return create_session(None, REGION)  # moto-backed, with the read-only guard installed


@pytest.fixture
def env(tmp_path):
    with mock_aws():
        account_id = boto3.client("sts").get_caller_identity()["Account"]
        iam_backends[account_id]["global"].account_summary._account_mfa_enabled = 1  # see module docstring
        settings = Settings(data_dir=tmp_path, database_url=f"sqlite:///{(tmp_path / 't.db').as_posix()}",
                            cors_origins=("http://localhost:5173",))
        with TestClient(create_app(settings, FakeProvider()), base_url="http://127.0.0.1") as client:
            yield client, account_id


# ── seeding ──────────────────────────────────────────────────────────────────
# The hardened baseline plus misconfigurations is shared with demo mode.
seed = seed_account


# ── running a scenario through the API ───────────────────────────────────────
def run_scenario(client: TestClient) -> dict:
    account = client.post("/api/accounts", json={
        "display_name": "SME", "profile_name": "sandbox", "default_regions": [REGION]})
    assert account.status_code == 201, account.text
    started = client.post("/api/scans", json={"account_id": account.json()["id"]})
    assert started.status_code == 202, started.text
    scan_id = started.json()["id"]

    scan = client.get(f"/api/scans/{scan_id}").json()
    fails = client.get(f"/api/scans/{scan_id}/results", params={"status": "FAIL"}).json()
    compliance = client.get(f"/api/scans/{scan_id}/compliance").json()
    return {
        "scan": scan,
        "fails": fails,
        "failed_checks": {r["check_id"] for r in fails},
        "summary": client.get(f"/api/scans/{scan_id}/summary").json(),
        "scores": {f["framework"]: f["score_percent"] for f in compliance["frameworks"]},
        "errors": client.get(f"/api/scans/{scan_id}/errors").json(),
        "all_results": client.get(f"/api/scans/{scan_id}/results").json(),
    }


def _severity(outcome: dict, check_id: str) -> set[str]:
    return {r["severity"] for r in outcome["fails"] if r["check_id"] == check_id}


def _assert_clean_run(outcome: dict) -> None:
    """The scan finished, every API call succeeded and all 32 checks produced a result."""
    assert outcome["scan"]["status"] == "completed", outcome["scan"]
    assert outcome["errors"] == []
    assert outcome["scan"]["count_error"] == 0
    assert len({r["check_id"] for r in outcome["all_results"]}) == 32


def test_scenario_a_insecure_environment(env):
    """Public S3 access, IAM user without MFA, SSH open to the internet, CloudTrail disabled."""
    client, account_id = env
    seed(account_id, user_mfa=False, public_bucket=True, ssh_open=True, cloudtrail=False)
    outcome = run_scenario(client)
    _assert_clean_run(outcome)

    assert outcome["failed_checks"] == {
        "CS-S3-001",   # account-level Block Public Access off
        "CS-S3-002",   # bucket-level Block Public Access off (escalated: bucket is public)
        "CS-S3-003",   # bucket ACL grants AllUsers read
        "CS-IAM-006",  # console user without MFA
        "CS-NET-001",  # SSH open to 0.0.0.0/0
        "CS-LOG-001",  # no active multi-region CloudTrail trail
    }
    assert _severity(outcome, "CS-S3-003") == {"Critical"}
    assert _severity(outcome, "CS-S3-002") == {"Critical"}  # context rule R3
    assert _severity(outcome, "CS-IAM-006") == {"High"}
    assert _severity(outcome, "CS-NET-001") == {"High"}
    assert _severity(outcome, "CS-LOG-001") == {"High"}
    assert all(score < 100 for score in outcome["scores"].values())
    assert outcome["summary"]["open_findings_by_severity"]["Critical"] == 2


def test_scenario_b_partially_secured_environment(env):
    """CloudTrail on, user MFA on, S3 public access blocked; network rules and KMS rotation still insecure."""
    client, account_id = env
    seed(account_id, ssh_open=True, rdp_open_ipv6=True, kms_rotation=False)
    outcome = run_scenario(client)
    _assert_clean_run(outcome)

    assert outcome["failed_checks"] == {
        "CS-NET-001",  # SSH open to 0.0.0.0/0
        "CS-NET-002",  # RDP open to ::/0
        "CS-KMS-001",  # customer managed key without rotation
    }
    assert _severity(outcome, "CS-KMS-001") == {"Medium"}
    assert all(0 < score < 100 for score in outcome["scores"].values())


def test_scenario_c_secure_environment(env):
    """Every implemented check satisfied: zero failed findings and 100% scores."""
    client, account_id = env
    seed(account_id)
    outcome = run_scenario(client)
    _assert_clean_run(outcome)

    assert outcome["failed_checks"] == set()
    assert outcome["scan"]["count_fail"] == 0
    assert outcome["scan"]["posture_score"] == 100.0
    assert outcome["scores"] == {"CIS_AWS_3.0.0": 100.0, "NIST_CSF_2.0": 100.0, "ISO27001_2022": 100.0}


def test_scores_improve_from_a_to_b_to_c(tmp_path):
    """Compliance scores rank the three environments in order of how secure they are."""
    scores = {}
    for name, flags in (("A", {"user_mfa": False, "public_bucket": True, "ssh_open": True, "cloudtrail": False}),
                        ("B", {"ssh_open": True, "rdp_open_ipv6": True, "kms_rotation": False}),
                        ("C", {})):
        with mock_aws():
            account_id = boto3.client("sts").get_caller_identity()["Account"]
            iam_backends[account_id]["global"].account_summary._account_mfa_enabled = 1
            data = tmp_path / name
            settings = Settings(data_dir=data, database_url=f"sqlite:///{(data / 't.db').as_posix()}",
                                cors_origins=("http://localhost:5173",))
            with TestClient(create_app(settings, FakeProvider()), base_url="http://127.0.0.1") as client:
                seed(account_id, **flags)
                outcome = run_scenario(client)
                scores[name] = outcome["scores"] | {"posture": outcome["scan"]["posture_score"]}
    for key in scores["A"]:
        assert scores["A"][key] < scores["B"][key] < scores["C"][key] == 100.0, (key, scores)


def test_scenario_a_pdf_report(env, monkeypatch):
    """The PDF for the insecure scenario has every required section and the seeded findings."""
    monkeypatch.setattr(rl_config, "pageCompression", 0)  # keep text searchable in the raw PDF
    client, account_id = env
    seed(account_id, user_mfa=False, public_bucket=True, ssh_open=True, cloudtrail=False)
    scan_id = run_scenario(client)["scan"]["id"]

    response = client.get(f"/api/scans/{scan_id}/report.pdf")
    assert response.status_code == 200
    assert response.headers["content-type"] == "application/pdf"
    pdf = response.content
    assert pdf.startswith(b"%PDF-")
    for text in (b"1. Executive summary", b"2. Severity classification", b"3. Compliance score breakdown",
                 b"4. Findings summary", b"5. Remediation recommendations",
                 b"Overall risk: Critical", b"CS-NET-001", b"How to fix:", b"not a CIS"):
        assert text in pdf, text
    assert account_id.encode() not in pdf  # account ID is redacted


def test_scan_history_is_kept_per_account(env):
    """A second scan of the same account is stored alongside the first, not over it."""
    client, account_id = env
    seed(account_id, ssh_open=True)
    first = run_scenario(client)["scan"]
    second = client.post("/api/scans", json={"account_id": first["account_id"]}).json()
    history = client.get("/api/scans", params={"account_id": first["account_id"]}).json()
    assert [s["id"] for s in history] == [second["id"], first["id"]]
    assert all(s["status"] == "completed" and s["count_fail"] == 1 for s in history)
