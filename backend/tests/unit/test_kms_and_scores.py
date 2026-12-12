"""Unit tests for the KMS and CloudTrail-encryption checks and the compliance score."""

from __future__ import annotations

from cloudsentry.checks.audit_logging import trail_kms_encryption
from cloudsentry.checks.kms import kms_key_rotation
from cloudsentry.compliance import compliance_percent, framework_coverage
from cloudsentry.catalogue import load_catalogue
from cloudsentry.rules import Status
from tests.helpers import REGION, access_denied, snapshot_with

KEY_ARN = "arn:aws:kms:ap-southeast-1:123456789012:key/k1"


def _key(rotation=False, **meta):
    metadata = {"KeyState": "Enabled", "KeySpec": "SYMMETRIC_DEFAULT", "Origin": "AWS_KMS", "Description": ""}
    metadata.update(meta)
    return {"KeyId": "k1", "Arn": KEY_ARN, "metadata": metadata, "rotation_enabled": rotation}


def _run_kms(*keys):
    return list(kms_key_rotation(snapshot_with({("kms.keys", REGION): list(keys)}), REGION))


# ── CS-KMS-001 ───────────────────────────────────────────────────────────────
def test_kms_rotation_enabled_passes():
    [finding] = _run_kms(_key(rotation=True))
    assert finding.status is Status.PASS and finding.resource_id == KEY_ARN


def test_kms_rotation_disabled_fails():
    [finding] = _run_kms(_key(rotation=False))
    assert finding.status is Status.FAIL
    assert finding.evidence["KeyRotationEnabled"] is False


def test_kms_keys_that_cannot_rotate_are_not_assessed():
    # Asymmetric, imported-material, disabled and pending-deletion keys cannot have rotation enabled.
    assert _run_kms(_key(KeySpec="RSA_2048"), _key(Origin="EXTERNAL"), _key(KeyState="Disabled"),
                    _key(KeyState="PendingDeletion")) == []


def test_kms_rotation_status_error_is_error_not_pass():
    [finding] = _run_kms(_key(rotation=access_denied("kms:GetKeyRotationStatus")))
    assert finding.status is Status.ERROR


def test_kms_metadata_error_is_error_not_pass():
    [finding] = _run_kms({"KeyId": "k1", "Arn": KEY_ARN, "metadata": access_denied("kms:DescribeKey"),
                          "rotation_enabled": None})
    assert finding.status is Status.ERROR


def test_kms_no_customer_keys_yields_nothing():
    assert _run_kms() == []


# ── CS-LOG-004 ───────────────────────────────────────────────────────────────
def _trail(kms_key):
    return {"Name": "t", "TrailARN": "arn:aws:cloudtrail:us-east-1:123456789012:trail/t", "HomeRegion": "us-east-1",
            "IsMultiRegionTrail": True, "LogFileValidationEnabled": True, "IsLogging": True, "KmsKeyId": kms_key}


def test_trail_with_kms_key_passes():
    [finding] = trail_kms_encryption(snapshot_with({"cloudtrail.trails": [_trail(KEY_ARN)]}), "global")
    assert finding.status is Status.PASS


def test_trail_without_kms_key_fails():
    [finding] = trail_kms_encryption(snapshot_with({"cloudtrail.trails": [_trail(None)]}), "global")
    assert finding.status is Status.FAIL


# ── compliance score ─────────────────────────────────────────────────────────
def _summary(passed=0, failed=0, incomplete=0, na=0, not_assessed=0):
    return {"Passed": passed, "Failed": failed, "Incomplete": incomplete, "Not applicable": na,
            "Not assessed": not_assessed}


def test_compliance_percent_counts_only_definite_results():
    assert compliance_percent(_summary(passed=3, failed=1, incomplete=5, na=2, not_assessed=9)) == 75.0


def test_compliance_percent_is_none_when_nothing_assessed():
    assert compliance_percent(_summary(incomplete=2, na=1, not_assessed=4)) is None


def test_compliance_percent_rounds_to_one_decimal():
    assert compliance_percent(_summary(passed=2, failed=1)) == 66.7


def test_framework_coverage_includes_score_for_each_framework():
    catalogue = load_catalogue()
    results = [(cid, "PASS") for cid in catalogue.checks]
    coverage = framework_coverage(catalogue, results)
    assert {f["score_percent"] for f in coverage["frameworks"]} == {100.0}
    results[0] = (results[0][0], "FAIL")
    assert all(f["score_percent"] < 100 for f in framework_coverage(catalogue, results)["frameworks"]
               if any(m.framework == f["framework"] for m in catalogue.checks[results[0][0]].mappings))
