"""Scan comparison: classification of findings between two scans of one account."""

from __future__ import annotations

import pytest

from cloudsentry.catalogue import load_catalogue
from cloudsentry.comparison import compare_scans, previous_scan
from cloudsentry.db import init_db, make_engine
from cloudsentry.db.models import AwsAccount, CheckResultRecord, Scan

REGION = "us-east-1"
CATALOGUE = load_catalogue()


@pytest.fixture
def db(tmp_path):
    factory = init_db(make_engine(f"sqlite:///{(tmp_path / 'c.db').as_posix()}"))
    with factory() as session:
        session.add(AwsAccount(display_name="A", aws_account_id="123456789012", profile_name="a",
                               default_regions=[REGION]))
        session.add(AwsAccount(display_name="B", aws_account_id="210987654321", profile_name="b",
                               default_regions=[REGION]))
        session.commit()
        yield session


def add_scan(db, results, *, account_id=1, status="completed", regions=(REGION,), posture=None,
             catalogue_version=CATALOGUE.version):
    """``results`` is a list of (check_id, resource_id, status) or (check_id, resource_id, status, region)."""
    scan = Scan(account_id=account_id, status=status, regions=list(regions), engine_version="t",
                catalogue_version=catalogue_version, posture_score=posture,
                count_fail=sum(1 for r in results if r[2] == "FAIL"),
                count_error=sum(1 for r in results if r[2] == "ERROR"))
    db.add(scan)
    db.flush()
    for r in results:
        check_id, resource, result_status = r[:3]
        db.add(CheckResultRecord(scan_id=scan.id, check_id=check_id, status=result_status,
                                 severity=CATALOGUE.checks[check_id].severity if result_status == "FAIL" else None,
                                 region=r[3] if len(r) > 3 else REGION, resource_type="T", resource_id=resource,
                                 message="m", evidence={}))
    db.commit()
    return scan


def ids(items):
    return {(i["check_id"], i["resource_id"]) for i in items}


def test_first_scan_has_nothing_to_compare(db):
    scan = add_scan(db, [("CS-S3-003", "b1", "FAIL")])
    result = compare_scans(db, scan, CATALOGUE)
    assert result["previous"] is None
    assert result["new"] == [] and result["counts"]["new"] == 0


def test_findings_are_classified(db):
    add_scan(db, [
        ("CS-S3-003", "fixed-bucket", "FAIL"),
        ("CS-S3-003", "still-bucket", "FAIL"),
        ("CS-IAM-006", "alice", "FAIL"),      # will be ERROR
        ("CS-NET-001", "sg-gone", "FAIL"),    # will disappear
        ("CS-NET-001", "sg-new", "PASS"),     # will fail
        ("CS-KMS-001", "key-1", "ERROR"),     # will fail
    ], posture=70.0)
    scan = add_scan(db, [
        ("CS-S3-003", "fixed-bucket", "PASS"),
        ("CS-S3-003", "still-bucket", "FAIL"),
        ("CS-IAM-006", "alice", "ERROR"),
        ("CS-NET-001", "sg-new", "FAIL"),
        ("CS-KMS-001", "key-1", "FAIL"),
        ("CS-NET-002", "sg-brand-new", "FAIL"),
    ], posture=75.5)
    result = compare_scans(db, scan, CATALOGUE)

    assert ids(result["fixed"]) == {("CS-S3-003", "fixed-bucket")}
    assert ids(result["new"]) == {("CS-NET-001", "sg-new"), ("CS-KMS-001", "key-1"), ("CS-NET-002", "sg-brand-new")}
    assert {i["resource_id"]: i["previous_status"] for i in result["new"]} == {
        "sg-new": "PASS", "key-1": "ERROR", "sg-brand-new": None}
    assert ids(result["not_rechecked"]) == {("CS-IAM-006", "alice")}
    assert ids(result["no_longer_reported"]) == {("CS-NET-001", "sg-gone")}
    assert result["counts"] == {"new": 3, "fixed": 1, "still_failing": 1, "not_rechecked": 1, "no_longer_reported": 1}
    assert result["posture_change"] == 5.5


def test_error_is_never_counted_as_fixed(db):
    add_scan(db, [("CS-S3-003", "b1", "FAIL")])
    scan = add_scan(db, [("CS-S3-003", "b1", "ERROR")])
    result = compare_scans(db, scan, CATALOGUE)
    assert result["fixed"] == [] and result["counts"]["not_rechecked"] == 1
    assert any("ERROR" in c for c in result["caveats"])


def test_same_resource_in_another_region_is_a_different_finding(db):
    add_scan(db, [("CS-NET-001", "sg-1", "FAIL", "us-east-1")])
    scan = add_scan(db, [("CS-NET-001", "sg-1", "FAIL", "eu-west-1")], regions=("eu-west-1",))
    result = compare_scans(db, scan, CATALOGUE)
    assert result["counts"]["new"] == 1 and result["counts"]["no_longer_reported"] == 1
    assert any("different regions" in c for c in result["caveats"])


def test_compares_with_latest_finished_scan_of_same_account_only(db):
    add_scan(db, [("CS-S3-003", "b1", "FAIL")])                     # 1: older finished scan
    latest = add_scan(db, [("CS-S3-003", "b1", "PASS")])            # 2: latest finished scan
    add_scan(db, [], status="failed")                               # 3: failed scan, skipped
    add_scan(db, [("CS-S3-003", "b1", "FAIL")], account_id=2)       # 4: other account, skipped
    scan = add_scan(db, [("CS-S3-003", "b1", "FAIL")])              # 5
    assert previous_scan(db, scan).id == latest.id
    result = compare_scans(db, scan, CATALOGUE)
    assert result["previous"]["id"] == latest.id
    assert ids(result["new"]) == {("CS-S3-003", "b1")} and result["fixed"] == []


def test_framework_scores_and_catalogue_caveat(db):
    add_scan(db, [("CS-S3-003", "b1", "FAIL")], catalogue_version="0.2.0")
    scan = add_scan(db, [("CS-S3-003", "b1", "PASS")])
    result = compare_scans(db, scan, CATALOGUE)
    nist = next(f for f in result["frameworks"] if f["framework"] == "NIST_CSF_2.0")
    assert nist["previous"] == 0.0 and nist["current"] == 100.0 and nist["change"] == 100.0
    cis = next(f for f in result["frameworks"] if f["framework"] == "CIS_AWS_3.0.0")
    assert cis["change"] is None  # CS-S3-003 has no CIS mapping: nothing assessed, no score to compare
    assert any("catalogue changed" in c for c in result["caveats"])
