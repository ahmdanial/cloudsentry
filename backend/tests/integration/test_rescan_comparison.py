"""Fix-and-rescan through the API: the comparison shows what the owner fixed.

The insecure Scenario A account is scanned, two issues are then fixed directly in the
emulated account (as the owner would in the AWS console; CloudSentry itself never
changes AWS), and the account is scanned again.
"""

from __future__ import annotations

import boto3

from tests.integration.test_scenarios import REGION, env, run_scenario, seed  # noqa: F401  (env is a fixture)


def _fix_mfa_and_ssh() -> None:
    iam = boto3.client("iam")
    serial = iam.create_virtual_mfa_device(VirtualMFADeviceName="alice")["VirtualMFADevice"]["SerialNumber"]
    iam.enable_mfa_device(UserName="alice", SerialNumber=serial, AuthenticationCode1="123456",
                          AuthenticationCode2="654321")
    ec2 = boto3.client("ec2", region_name=REGION)
    web = ec2.describe_security_groups(Filters=[{"Name": "group-name", "Values": ["web"]}])["SecurityGroups"][0]
    ec2.revoke_security_group_ingress(GroupId=web["GroupId"], IpPermissions=[
        {"IpProtocol": "tcp", "FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}])


def test_rescan_shows_fixed_issues_and_score_gain(env):  # noqa: F811
    client, account_id = env
    seed(account_id, user_mfa=False, public_bucket=True, ssh_open=True, cloudtrail=False)
    first = run_scenario(client)["scan"]

    first_comparison = client.get(f"/api/scans/{first['id']}/comparison").json()
    assert first_comparison["previous"] is None

    _fix_mfa_and_ssh()
    second = client.post("/api/scans", json={"account_id": first["account_id"]}).json()
    response = client.get(f"/api/scans/{second['id']}/comparison")
    assert response.status_code == 200
    comparison = response.json()

    assert comparison["previous"]["id"] == first["id"]
    assert {i["check_id"] for i in comparison["fixed"]} == {"CS-IAM-006", "CS-NET-001"}
    assert all(i["current_status"] == "PASS" for i in comparison["fixed"])
    assert comparison["new"] == []
    assert comparison["counts"]["still_failing"] == 4  # S3-001, S3-002, S3-003, LOG-001
    assert comparison["counts"]["not_rechecked"] == 0 and comparison["counts"]["no_longer_reported"] == 0
    assert comparison["posture_change"] > 0
    assert all(f["change"] is not None and f["change"] >= 0 for f in comparison["frameworks"])
    assert comparison["caveats"] == []


def test_rescan_without_changes_reports_no_change(env):  # noqa: F811
    client, account_id = env
    seed(account_id, ssh_open=True)
    first = run_scenario(client)["scan"]
    second = client.post("/api/scans", json={"account_id": first["account_id"]}).json()
    comparison = client.get(f"/api/scans/{second['id']}/comparison").json()
    assert comparison["counts"] == {"new": 0, "fixed": 0, "still_failing": 1, "not_rechecked": 0,
                                    "no_longer_reported": 0}
    assert comparison["posture_change"] == 0.0


def test_comparison_errors(env):  # noqa: F811
    client, _ = env
    assert client.get("/api/scans/999/comparison").status_code == 404


def test_pdf_shows_changes_since_previous_scan(env, monkeypatch):  # noqa: F811
    from reportlab import rl_config
    monkeypatch.setattr(rl_config, "pageCompression", 0)  # keep text searchable in the raw PDF
    client, account_id = env
    seed(account_id, user_mfa=False, public_bucket=True, ssh_open=True, cloudtrail=False)
    first = run_scenario(client)["scan"]
    first_pdf = client.get(f"/api/scans/{first['id']}/report.pdf").content
    assert b"Changes since previous scan" in first_pdf
    assert b"first finished scan of this account" in first_pdf

    _fix_mfa_and_ssh()
    second = client.post("/api/scans", json={"account_id": first["account_id"]}).json()
    pdf = client.get(f"/api/scans/{second['id']}/report.pdf").content
    for text in (b"Changes since previous scan", f"Compared with scan {first['id']}".encode(),
                 b"new issue", b"Fixed", b"CS-IAM-006", b"CS-NET-001", b"Posture score", b"still failing"):
        assert text in pdf, text
    assert account_id.encode() not in pdf  # resource ARNs in the change table are redacted too
