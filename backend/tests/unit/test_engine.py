"""Engine, catalogue, scoring and read-only guard tests."""

from __future__ import annotations

import boto3
import pytest
from moto import mock_aws

from cloudsentry.aws.session import ReadOnlyViolation, create_session, is_read_only_operation
from cloudsentry.checks.storage import ebs_default_encryption
from cloudsentry.catalogue import CatalogueError, load_catalogue, parse_catalogue
from cloudsentry.engine import evaluate, validate_registry
from cloudsentry.rules import Finding, Status
from cloudsentry.scoring import posture_score
from tests.helpers import REGION, access_denied, snapshot_with

# ── catalogue ────────────────────────────────────────────────────────────────

def test_catalogue_matches_registry():
    validate_registry(load_catalogue())


def test_every_check_has_nist_and_iso_mapping():
    for meta in load_catalogue().checks.values():
        frameworks = {m.framework for m in meta.mappings}
        assert {"NIST_CSF_2.0", "ISO27001_2022"} <= frameworks, meta.id


def test_cis_mappings_are_direct_and_others_supporting():
    for meta in load_catalogue().checks.values():
        for m in meta.mappings:
            assert m.mapping_type == ("direct" if m.framework == "CIS_AWS_3.0.0" else "supporting"), meta.id


def test_unknown_control_is_rejected():
    checks = {"version": "x", "checks": [{
        "id": "CS-T-001", "title": "t", "category": "IAM", "service": "iam", "scope": "global",
        "resource_type": "r", "severity": "Low", "description": "d", "rationale": "r",
        "remediation": {"text": "fix"}, "mappings": [{"framework": "NIST_CSF_2.0", "control": "PR.XX-99"}],
    }]}
    with pytest.raises(CatalogueError, match="unknown control"):
        parse_catalogue(checks, {"frameworks": {"NIST_CSF_2.0": {"PR.AA-01": "x"}}})


def test_registry_mismatch_is_rejected():
    with pytest.raises(CatalogueError, match="CS-FAKE-001"):
        validate_registry(load_catalogue(), {"CS-FAKE-001": lambda s, r: []})


# ── engine semantics ─────────────────────────────────────────────────────────

def _single_check_catalogue(check_id: str):
    full = load_catalogue()
    return type(full)(version=full.version, checks={check_id: full.checks[check_id]}, controls=full.controls)


def test_unavailable_dataset_becomes_error():
    snap = snapshot_with({("ec2.ebs_encryption_by_default", REGION): access_denied("ec2:GetEbsEncryptionByDefault")})
    catalogue = _single_check_catalogue("CS-EBS-001")
    [result] = evaluate(snap, catalogue, {"CS-EBS-001": ebs_default_encryption})
    assert result.status is Status.ERROR
    assert result.severity is None


def test_check_exception_becomes_error():
    def broken(snapshot, region):
        raise ValueError("bug")

    [result] = evaluate(snapshot_with({}), _single_check_catalogue("CS-IAM-001"), {"CS-IAM-001": broken})
    assert result.status is Status.ERROR


def test_no_findings_becomes_not_applicable():
    [result] = evaluate(snapshot_with({}), _single_check_catalogue("CS-IAM-006"), {"CS-IAM-006": lambda s, r: []})
    assert result.status is Status.NOT_APPLICABLE


def test_regional_check_runs_per_region_and_fail_gets_severity():
    regions = ["us-east-1", "eu-west-1"]
    snap = snapshot_with({("x", r): None for r in regions}, regions=regions)
    results = evaluate(snap, _single_check_catalogue("CS-EBS-001"),
                       {"CS-EBS-001": lambda s, r: [Finding.failed(r, "f")]})
    assert [(r.region, r.severity) for r in results] == [("us-east-1", "Medium"), ("eu-west-1", "Medium")]


# ── scoring ──────────────────────────────────────────────────────────────────

def test_posture_score_weights_and_exclusions():
    results = [
        (Status.FAIL, "Critical"),   # 10 failed
        (Status.PASS, "High"),       # 5
        (Status.PASS, "Low"),        # 1
        (Status.ERROR, "Critical"),  # excluded
        (Status.NOT_APPLICABLE, "High"),  # excluded
    ]
    assert posture_score(results) == round(100 * (1 - 10 / 16), 1)


def test_posture_score_none_when_nothing_evaluated():
    assert posture_score([(Status.ERROR, "High")]) is None


# ── read-only guard ──────────────────────────────────────────────────────────

@pytest.mark.parametrize("name, allowed", [
    ("DescribeSecurityGroups", True), ("GetBucketAcl", True), ("ListUsers", True),
    ("GenerateCredentialReport", True), ("PutBucketAcl", False), ("DeleteBucket", False),
    ("CreateUser", False), ("AuthorizeSecurityGroupIngress", False), ("RevokeSecurityGroupIngress", False),
])
def test_read_only_operation_classification(name, allowed):
    assert is_read_only_operation(name) is allowed


@mock_aws
def test_guard_blocks_mutating_call_before_it_is_sent():
    boto3.client("s3", region_name="us-east-1").create_bucket(Bucket="victim")  # setup without guard
    session = create_session(profile_name=None, region_name="us-east-1")
    s3 = session.client("s3")
    with pytest.raises(ReadOnlyViolation):
        s3.delete_bucket(Bucket="victim")
    assert [b["Name"] for b in s3.list_buckets()["Buckets"]] == ["victim"]
