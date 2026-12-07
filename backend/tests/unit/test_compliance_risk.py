"""Unit tests for framework coverage (compliance.py) and contextual severity (risk.py)."""

from __future__ import annotations

import pytest

from cloudsentry.catalogue import load_catalogue
from cloudsentry.compliance import (
    DISCLAIMER, FAILED, INCOMPLETE, NOT_APPLICABLE, NOT_ASSESSED, PASSED, check_statuses, framework_coverage,
)
from cloudsentry.engine import CheckResult
from cloudsentry.risk import apply_context
from cloudsentry.rules import Status

CATALOGUE = load_catalogue()


def _framework(coverage: dict, name: str) -> dict:
    return next(f for f in coverage["frameworks"] if f["framework"] == name)


def _control(coverage: dict, framework: str, control_id: str) -> dict:
    return next(c for c in _framework(coverage, framework)["controls"] if c["control_id"] == control_id)


# ── check_statuses ───────────────────────────────────────────────────────────
def test_check_status_precedence_fail_error_pass_na():
    results = [("A", "PASS"), ("A", "FAIL"), ("A", "ERROR"),
               ("B", "PASS"), ("B", "ERROR"),
               ("C", "NOT_APPLICABLE"), ("C", "PASS"),
               ("D", "NOT_APPLICABLE")]
    assert check_statuses(results) == {"A": "FAIL", "B": "ERROR", "C": "PASS", "D": "NOT_APPLICABLE"}


# ── framework_coverage ───────────────────────────────────────────────────────
def test_coverage_always_carries_disclaimer_and_all_frameworks():
    coverage = framework_coverage(CATALOGUE, [])
    assert coverage["disclaimer"] == DISCLAIMER
    assert "not a certification" in coverage["disclaimer"]
    assert {f["framework"] for f in coverage["frameworks"]} == set(CATALOGUE.controls)


def test_every_listed_control_appears_exactly_once():
    coverage = framework_coverage(CATALOGUE, [])
    for framework in coverage["frameworks"]:
        ids = [c["control_id"] for c in framework["controls"]]
        assert sorted(ids) == sorted(CATALOGUE.controls[framework["framework"]])
        assert sum(framework["summary"].values()) == len(ids)


def test_controls_without_mapped_checks_are_not_assessed():
    """Coverage is never overstated: an unmapped control cannot be 'Passed'."""
    mapped = {(m.framework, m.control_id) for meta in CATALOGUE.checks.values() for m in meta.mappings}
    all_pass = [(check_id, "PASS") for check_id in CATALOGUE.checks]
    coverage = framework_coverage(CATALOGUE, all_pass)
    for framework in coverage["frameworks"]:
        for control in framework["controls"]:
            key = (framework["framework"], control["control_id"])
            if key in mapped:
                assert control["status"] == PASSED, key
            else:
                assert control["status"] == NOT_ASSESSED and control["checks"] == [], key


def test_control_status_follows_worst_mapped_check():
    # CIS 1.10 maps only CS-IAM-006 in the catalogue; NIST PR.AA-03 maps CS-IAM-002 and CS-IAM-006.
    assert [c["check_id"] for c in _control(framework_coverage(CATALOGUE, []), "CIS_AWS_3.0.0", "1.10")["checks"]] \
        == ["CS-IAM-006"]

    def status(results, framework, control):
        return _control(framework_coverage(CATALOGUE, results), framework, control)["status"]

    assert status([("CS-IAM-006", "FAIL")], "CIS_AWS_3.0.0", "1.10") == FAILED
    assert status([("CS-IAM-006", "ERROR")], "CIS_AWS_3.0.0", "1.10") == INCOMPLETE
    assert status([("CS-IAM-006", "NOT_APPLICABLE")], "CIS_AWS_3.0.0", "1.10") == NOT_APPLICABLE
    assert status([("CS-IAM-002", "PASS"), ("CS-IAM-006", "FAIL")], "NIST_CSF_2.0", "PR.AA-03") == FAILED
    assert status([("CS-IAM-002", "PASS"), ("CS-IAM-006", "ERROR")], "NIST_CSF_2.0", "PR.AA-03") == INCOMPLETE


def test_mapped_check_that_did_not_run_is_reported_not_run():
    control = _control(framework_coverage(CATALOGUE, [("CS-IAM-002", "PASS")]), "NIST_CSF_2.0", "PR.AA-03")
    assert {c["check_id"]: c["status"] for c in control["checks"]} == {"CS-IAM-002": "PASS", "CS-IAM-006": "NOT_RUN"}
    # Only checks that ran decide the control status.
    assert control["status"] == PASSED


def test_controls_are_sorted_naturally():
    cis = [c["control_id"] for c in _framework(framework_coverage(CATALOGUE, []), "CIS_AWS_3.0.0")["controls"]]
    assert cis.index("1.9") < cis.index("1.10") < cis.index("1.12")


def test_every_mapping_references_a_listed_control():
    for meta in CATALOGUE.checks.values():
        for m in meta.mappings:
            assert m.control_id in CATALOGUE.controls[m.framework], (meta.id, m.framework, m.control_id)


# ── risk.apply_context ───────────────────────────────────────────────────────
BUCKET = "arn:aws:s3:::b"


def _fail(check_id: str, evidence: dict | None = None, resource: str = BUCKET) -> CheckResult:
    return CheckResult(check_id, Status.FAIL, "global", "AWS::S3::Bucket", resource, "m", evidence or {},
                       severity=CATALOGUE.checks[check_id].severity)


def _by_check(results):
    return {r.check_id: r for r in results}


def test_r1_neutralised_public_acl_becomes_low():
    results = _by_check(apply_context([_fail("CS-S3-003", {"ignore_public_acls_in_force": True})]))
    assert results["CS-S3-003"].severity == "Low"
    assert results["CS-S3-003"].severity_reason.startswith("R1")


def test_r2_neutralised_public_policy_becomes_low():
    results = _by_check(apply_context([_fail("CS-S3-004", {"restrict_public_buckets_in_force": True})]))
    assert results["CS-S3-004"].severity == "Low"
    assert results["CS-S3-004"].severity_reason.startswith("R2")


@pytest.mark.parametrize("in_force", [False, None])  # None = could not be determined: no downgrade
def test_public_findings_keep_critical_when_not_neutralised(in_force):
    results = _by_check(apply_context([
        _fail("CS-S3-003", {"ignore_public_acls_in_force": in_force}),
        _fail("CS-S3-004", {"restrict_public_buckets_in_force": in_force}),
    ]))
    assert results["CS-S3-003"].severity == "Critical" and results["CS-S3-003"].severity_reason is None
    assert results["CS-S3-004"].severity == "Critical" and results["CS-S3-004"].severity_reason is None


def test_r3_bucket_bpa_off_on_public_bucket_escalates_to_critical():
    results = _by_check(apply_context([
        _fail("CS-S3-002"),
        _fail("CS-S3-004", {"restrict_public_buckets_in_force": False}),
    ]))
    assert results["CS-S3-002"].severity == "Critical"
    assert results["CS-S3-002"].severity_reason.startswith("R3")


def test_r3_not_applied_when_public_access_is_neutralised_or_other_bucket():
    neutralised = _by_check(apply_context([
        _fail("CS-S3-002"), _fail("CS-S3-003", {"ignore_public_acls_in_force": True}),
    ]))
    assert neutralised["CS-S3-002"].severity == CATALOGUE.checks["CS-S3-002"].severity

    other = apply_context([_fail("CS-S3-002"), _fail("CS-S3-004", resource="arn:aws:s3:::other")])
    assert _by_check(other)["CS-S3-002"].severity == CATALOGUE.checks["CS-S3-002"].severity


def test_context_ignores_pass_results():
    passed = CheckResult("CS-S3-003", Status.PASS, "global", "AWS::S3::Bucket", BUCKET, "m",
                         {"ignore_public_acls_in_force": True})
    [result] = apply_context([passed])
    assert result.severity is None and result.severity_reason is None
