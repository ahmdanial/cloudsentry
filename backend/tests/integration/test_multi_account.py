"""Multi-account test: one CloudSentry installation scans four different AWS accounts.

Each emulated account belongs to a different SME and has a different security set-up.
The test registers all four in the same app (same database), scans each one through the
real API, and checks that:

- every account is identified by its own 12-digit AWS account ID;
- each account gets exactly the findings its own configuration should produce, so the
  four results differ from one another;
- no account's results, scan history or PDF report contain another account's data;
- posture and compliance scores rank the accounts by how secure they are.

The accounts are the ones demo mode uses (``cloudsentry.demo``), so this test also
proves that ``python -m cloudsentry --demo`` shows four different, correct results.
AWS is emulated with moto. Each extra account is reached through ``sts:AssumeRole``,
which in moto (as in AWS) returns credentials that act inside the target account.
The emulator limits described in ``test_scenarios`` apply here too.
"""

from __future__ import annotations

import re

import pytest
from fastapi.testclient import TestClient
from moto import mock_aws
from reportlab import rl_config

from cloudsentry.api.app import create_app
from cloudsentry.config import Settings
from cloudsentry.demo import DEMO_ACCOUNTS, DemoProvider
from tests.integration.test_scenarios import REGION

# The four simulated accounts of demo mode (profile -> business, account ID, set-up),
# with the exact failed checks each one must produce.
EXPECTED_FAILS = {
    "demo-retail-shop": {"CS-S3-001", "CS-S3-002", "CS-S3-003", "CS-IAM-006", "CS-NET-001", "CS-LOG-001"},
    "demo-dental-clinic": {"CS-NET-001", "CS-NET-002", "CS-KMS-001"},
    "demo-accounting-firm": set(),
    "demo-tech-startup": {"CS-IAM-006", "CS-NET-002", "CS-KMS-001"},
}
ACCOUNTS = {profile: (a.business, a.account_id, a.flags, EXPECTED_FAILS[profile]) for profile, a in DEMO_ACCOUNTS.items()}
ACCOUNT_IDS = {account_id for _, account_id, _, _ in ACCOUNTS.values()}


def _bucket_prefix(profile: str) -> str:
    return f"{profile.removeprefix('demo-')}-"


@pytest.fixture(scope="module")
def outcomes(tmp_path_factory):
    """Seed four accounts, register and scan each one in a single CloudSentry instance."""
    data = tmp_path_factory.mktemp("multi")
    with mock_aws():
        rl_config.pageCompression = 0  # keep PDF text searchable
        provider = DemoProvider()
        provider.seed_all()

        settings = Settings(data_dir=data, database_url=f"sqlite:///{(data / 't.db').as_posix()}",
                            cors_origins=("http://localhost:5173",))
        results = {}
        try:
            with TestClient(create_app(settings, provider), base_url="http://127.0.0.1") as client:
                for profile, (business, _, _, _) in ACCOUNTS.items():
                    account = client.post("/api/accounts", json={
                        "display_name": business, "profile_name": profile, "default_regions": [REGION]})
                    assert account.status_code == 201, account.text
                    scan = client.post("/api/scans", json={"account_id": account.json()["id"]}).json()
                    results[profile] = {"account": account.json(), "scan_id": scan["id"]}

                for profile, outcome in results.items():  # read back only after all four scans exist
                    scan_id, account_id = outcome["scan_id"], outcome["account"]["id"]
                    outcome["scan"] = client.get(f"/api/scans/{scan_id}").json()
                    outcome["results"] = client.get(f"/api/scans/{scan_id}/results").json()
                    outcome["errors"] = client.get(f"/api/scans/{scan_id}/errors").json()
                    outcome["summary"] = client.get(f"/api/scans/{scan_id}/summary").json()
                    outcome["scores"] = {f["framework"]: f["score_percent"] for f in
                                         client.get(f"/api/scans/{scan_id}/compliance").json()["frameworks"]}
                    outcome["history"] = client.get("/api/scans", params={"account_id": account_id}).json()
                    outcome["pdf"] = client.get(f"/api/scans/{scan_id}/report.pdf").content
                results["_all_accounts"] = client.get("/api/accounts").json()
        finally:
            rl_config.pageCompression = 1
    return results


def _failed(outcome: dict) -> set[str]:
    return {r["check_id"] for r in outcome["results"] if r["status"] == "FAIL"}


def test_each_profile_resolves_to_its_own_aws_account(outcomes):
    registered = {a["profile_name"]: a["aws_account_id"] for a in outcomes["_all_accounts"]}
    assert registered == {profile: account_id for profile, (_, account_id, _, _) in ACCOUNTS.items()}


@pytest.mark.parametrize("profile", list(ACCOUNTS))
def test_each_account_gets_exactly_its_own_findings(outcomes, profile):
    outcome = outcomes[profile]
    assert outcome["scan"]["status"] == "completed"
    assert outcome["errors"] == [] and outcome["scan"]["count_error"] == 0
    assert len({r["check_id"] for r in outcome["results"]}) == 32
    assert _failed(outcome) == ACCOUNTS[profile][3]


def test_the_four_accounts_produce_different_results(outcomes):
    failed_sets = [frozenset(_failed(outcomes[p])) for p in ACCOUNTS]
    assert len(set(failed_sets)) == len(ACCOUNTS)
    # The posture score depends only on the severity mix, so two accounts with the same mix
    # (here 2 High + 1 Medium) share it; their framework scores still differ because the
    # failed checks map to different controls.
    profiles = {(outcomes[p]["scan"]["posture_score"], *sorted(outcomes[p]["scores"].items())) for p in ACCOUNTS}
    assert len(profiles) == len(ACCOUNTS)
    assert outcomes["demo-dental-clinic"]["scan"]["posture_score"] == outcomes["demo-tech-startup"]["scan"]["posture_score"]
    assert outcomes["demo-dental-clinic"]["scores"] != outcomes["demo-tech-startup"]["scores"]


@pytest.mark.parametrize("profile", list(ACCOUNTS))
def test_results_never_contain_another_accounts_resources(outcomes, profile):
    own_id = ACCOUNTS[profile][1]
    other_ids = ACCOUNT_IDS - {own_id}
    other_prefixes = {_bucket_prefix(p) for p in ACCOUNTS if p != profile}
    for result in outcomes[profile]["results"]:
        text = f"{result['resource_id']} {result.get('resource_name') or ''} {result.get('message') or ''}"
        assert not {m for m in re.findall(r"\d{12}", text)} & other_ids, result
        assert not any(prefix in text for prefix in other_prefixes), result


@pytest.mark.parametrize("profile", list(ACCOUNTS))
def test_scan_history_is_separate_per_account(outcomes, profile):
    history = outcomes[profile]["history"]
    assert [s["id"] for s in history] == [outcomes[profile]["scan_id"]]


@pytest.mark.parametrize("profile", list(ACCOUNTS))
def test_each_pdf_reports_only_its_own_account(outcomes, profile):
    pdf = outcomes[profile]["pdf"]
    assert pdf.startswith(b"%PDF-")
    assert ACCOUNTS[profile][0].encode() in pdf  # this account's display name
    for other, (business, account_id, _, _) in ACCOUNTS.items():
        assert account_id.encode() not in pdf  # account IDs are always redacted
        if other != profile:
            assert business.encode() not in pdf
            assert _bucket_prefix(other).encode() not in pdf
    for check_id in ACCOUNTS[profile][3]:
        assert check_id.encode() in pdf


def test_scores_rank_accounts_by_security(outcomes):
    posture = {p: outcomes[p]["scan"]["posture_score"] for p in ACCOUNTS}
    assert posture["demo-accounting-firm"] == 100.0
    assert posture["demo-retail-shop"] < min(posture["demo-dental-clinic"], posture["demo-tech-startup"])
    assert outcomes["demo-accounting-firm"]["scores"] == {"CIS_AWS_3.0.0": 100.0, "NIST_CSF_2.0": 100.0,
                                                     "ISO27001_2022": 100.0}
    for profile in ("demo-retail-shop", "demo-dental-clinic", "demo-tech-startup"):
        assert all(score < 100 for score in outcomes[profile]["scores"].values()), profile


def test_print_comparison_table(outcomes):
    """Prints the per-account comparison (run with ``-s``) used as evidence in docs/12."""
    print("\n| Account | AWS account | PASS | FAIL | N/A | Posture | CIS | NIST | ISO | Open by severity | Failed checks |")
    print("|---|---|---|---|---|---|---|---|---|---|---|")
    for profile, (business, account_id, _, _) in ACCOUNTS.items():
        o = outcomes[profile]
        s = o["scan"]
        sev = o["summary"]["open_findings_by_severity"]
        sev_text = ", ".join(f"{k} {v}" for k, v in sev.items() if v) or "none"
        fails = ", ".join(sorted(_failed(o))) or "none"
        print(f"| {business} | {account_id} | {s['count_pass']} | {s['count_fail']} | {s['count_na']} "
              f"| {s['posture_score']} | {o['scores']['CIS_AWS_3.0.0']} | {o['scores']['NIST_CSF_2.0']} "
              f"| {o['scores']['ISO27001_2022']} | {sev_text} | {fails} |")
