"""The figures in the final evaluation come from this code, so its arithmetic is tested by hand-computed cases."""

from __future__ import annotations

from pathlib import Path

import pytest

from cloudsentry.catalogue import load_catalogue
from cloudsentry.evaluation import (
    FN, FP, TN, TP, UNEVALUATED, Expectation, classify, load_ground_truth, metrics, observe, read_aliases,
    reconcile_report, render_markdown, score, timing, uncovered_checks,
)
from cloudsentry.evaluation import prowler

GROUND_TRUTH = Path(__file__).resolve().parents[3] / "scripts" / "sandbox" / "ground_truth.yaml"
ACCOUNT = "123456789012"
ALIASES = {"nacl_open": "acl-1", "nacl_closed": "acl-2", "nacl_ordered": "acl-3", "vpc_noflow": "vpc-1",
           "vpc_flow": "vpc-2", "password_policy": "seeded", "instance_imdsv1": "i-1", "instance_imdsv2": "i-2"}
ALL_TIERS = ("base", "public", "trail", "compute")


def expectation(check="CS-X-001", match="res", expected="FAIL", **kw):
    return Expectation(check=check, label=match, match=match, expected=expected, tier="base", **kw)


def row(check="CS-X-001", resource="arn:res", status="FAIL", message="m", id_=1):
    return {"id": id_, "check_id": check, "resource_id": resource, "status": status, "message": message}


@pytest.mark.parametrize("expected, observed, outcome", [
    ("FAIL", "FAIL", TP), ("FAIL", "PASS", FN), ("FAIL", "MISSING", FN), ("FAIL", "ERROR", UNEVALUATED),
    ("PASS", "PASS", TN), ("PASS", "FAIL", FP), ("PASS", "ERROR", UNEVALUATED), ("PASS", "MISSING", UNEVALUATED),
])
def test_classification(expected, observed, outcome):
    assert classify(expected, observed) == outcome


def test_metrics_hand_computed():
    outcomes = [("FAIL", "FAIL")] * 8 + [("FAIL", "PASS")] * 2 + [("PASS", "FAIL")] + [("PASS", "PASS")] * 4 \
        + [("PASS", "ERROR")] * 5
    results = []
    expectations = []
    for i, (expected, observed) in enumerate(outcomes):
        expectations.append(expectation(match=f"r{i}/", expected=expected))
        results.append(row(resource=f"r{i}/", status=observed, id_=i))
    m = metrics(score(expectations, results))
    assert (m[TP], m[FN], m[FP], m[TN], m[UNEVALUATED], m["total"]) == (8, 2, 1, 4, 5, 20)
    assert m["precision"] == round(8 / 9, 4)
    assert m["recall"] == 0.8
    assert m["accuracy"] == 0.8
    assert m["false_positive_rate"] == 0.2
    assert m["false_negative_rate"] == 0.2
    assert m["evaluated_share"] == 0.75


def test_metrics_with_nothing_evaluated_are_none_not_perfect():
    m = metrics(score([expectation()], [row(resource="*", status="ERROR")]))
    assert m[UNEVALUATED] == 1
    assert m["precision"] is None and m["recall"] is None and m["accuracy"] is None


def test_observe_prefers_fail_and_detects_dataset_level_error():
    e = expectation()
    assert observe(e, [row(status="PASS"), row(status="FAIL")]) == "FAIL"
    assert observe(e, [row(resource="other", status="PASS")]) == "MISSING"
    assert observe(e, [row(resource="*", status="ERROR")]) == "ERROR"
    assert observe(e, [row(check="CS-Y-001", resource="*", status="ERROR")]) == "MISSING"


def test_not_applicable_on_a_seeded_resource_is_a_miss():
    assert observe(expectation(), [row(resource="-", status="NOT_APPLICABLE")]) == "MISSING"


def test_match_checks_message_as_well_as_resource():
    e = expectation(match="cloudsentry-test-ssh-open")
    assert observe(e, [row(resource="sg-1", message="Security group sg-1 (cloudsentry-test-ssh-open) exposes")]) == "FAIL"


def test_exact_suffix_separates_names_that_share_a_prefix():
    e = expectation(match="trail/test-trail", exact_suffix=True)
    assert observe(e, [row(resource="arn:trail/test-trail-validated", status="PASS")]) == "MISSING"
    assert observe(e, [row(resource="arn:trail/test-trail", status="FAIL")]) == "FAIL"


def test_real_ground_truth_loads_and_is_consistent_with_the_catalogue():
    expectations, manual, skipped = load_ground_truth(GROUND_TRUTH, ACCOUNT, ALIASES, ALL_TIERS)
    known = set(load_catalogue().checks)
    assert not skipped
    assert {e.check for e in expectations} <= known
    assert {m["check"] for m in manual} <= known
    # Labels must not expose the account ID or resource IDs in reports.
    assert not any(ACCOUNT in e.label or "acl-1" in e.label for e in expectations)


def test_real_ground_truth_has_no_duplicates_or_contradictions():
    expectations, _, _ = load_ground_truth(GROUND_TRUTH, ACCOUNT, ALIASES, ALL_TIERS)
    keys = [(e.check, e.match) for e in expectations]
    assert len(keys) == len(set(keys))


def test_every_check_is_covered_or_explicitly_manual():
    expectations, manual, _ = load_ground_truth(GROUND_TRUTH, ACCOUNT, ALIASES, ALL_TIERS)
    covered = {e.check for e in expectations} | {m["check"] for m in manual}
    assert covered == set(load_catalogue().checks)


def test_only_requested_tiers_are_loaded():
    base, _, _ = load_ground_truth(GROUND_TRUTH, ACCOUNT, ALIASES, ("base",))
    assert {e.tier for e in base} == {"base"}
    assert not any(e.check == "CS-RDS-001" for e in base)


def test_string_tier_is_one_tier_not_its_characters():
    base, _, _ = load_ground_truth(GROUND_TRUTH, ACCOUNT, ALIASES, "base")
    assert base and {e.tier for e in base} == {"base"}


def test_condition_skips_when_password_policy_was_not_seeded():
    aliases = {**ALIASES, "password_policy": "existing"}
    expectations, _, skipped = load_ground_truth(GROUND_TRUTH, ACCOUNT, aliases, ("base",))
    assert not any(e.check == "CS-IAM-004" for e in expectations)
    assert any("CS-IAM-004" in s for s in skipped)


def test_missing_seeded_alias_is_an_error_not_a_silent_skip():
    with pytest.raises(ValueError, match="nacl_open"):
        load_ground_truth(GROUND_TRUTH, ACCOUNT, {"password_policy": "seeded"}, ("base",))


def test_read_aliases(tmp_path):
    f = tmp_path / "s.txt"
    f.write_text("a=1\nb=x=y\n\n", encoding="utf-8")
    assert read_aliases(f) == {"a": "1", "b": "x=y"}
    assert read_aliases(tmp_path / "absent.txt") == {}


def _report(fails=("CS-X-001", "arn:res"), shown=1, passed=3, failed=1):
    findings = f'<div class="finding">{fails[0]} {fails[1]}</div>' * shown
    return f"{findings}<b>{passed}</b> passed and <b>{failed}</b> failed"


def test_reconcile_clean_report():
    assert reconcile_report(_report(), [row()], {"PASS": 3, "FAIL": 1}) == []


def test_reconcile_finds_missing_finding_and_wrong_counts():
    problems = reconcile_report(_report(shown=0, passed=2), [row()], {"PASS": 3, "FAIL": 1})
    assert any("shows 0 findings" in p for p in problems)
    assert any("missing from the report" in p for p in problems)
    assert any("3 passed" in p for p in problems)


def test_reconcile_compares_escaped_resource_names():
    html_body = '<div class="finding accepted">CS-X-001 a&amp;b</div><b>0</b> passed and <b>1</b> failed'
    assert reconcile_report(html_body, [row(resource="a&b")], {"PASS": 0, "FAIL": 1}) == []


def test_timing_groups_by_region_count_and_skips_failed_scans():
    scans = [
        {"status": "completed", "duration_ms": 1000, "regions": ["a"]},
        {"status": "partial", "duration_ms": 3000, "regions": ["a"]},
        {"status": "completed", "duration_ms": 2000, "regions": ["a"]},
        {"status": "failed", "duration_ms": None, "regions": ["a"]},
        {"status": "completed", "duration_ms": 9000, "regions": ["a", "b"]},
    ]
    assert timing(scans) == {
        1: {"runs": 3, "median_s": 2.0, "min_s": 1.0, "max_s": 3.0},
        2: {"runs": 1, "median_s": 9.0, "min_s": 9.0, "max_s": 9.0},
    }


SCAN = {"id": 7, "status": "completed", "finished_at": "t", "regions": ["r"], "engine_version": "1",
        "catalogue_version": "1", "duration_ms": 5}


def test_emulator_report_is_labelled_not_citable():
    text = render_markdown("emulator", SCAN, ["base"], [], [], [], [], {"no_fail_case": [], "no_pass_case": []})
    assert "TOOL VALIDATION ONLY" in text
    aws = render_markdown("aws", SCAN, ["base"], [], [], [], [], {"no_fail_case": [], "no_pass_case": []})
    assert "TOOL VALIDATION ONLY" not in aws


def test_uncovered_checks():
    scored = score([expectation(check="A", expected="FAIL"), expectation(check="B", expected="PASS")], [])
    assert uncovered_checks(scored, ["A", "B"]) == {"no_fail_case": ["B"], "no_pass_case": ["A"]}


# ── Prowler comparison ───────────────────────────────────────────────────────

def test_prowler_mapping_covers_exactly_the_catalogue():
    assert set(prowler.PROWLER_CHECKS) == set(load_catalogue().checks)


def test_prowler_csv_parsing(tmp_path):
    f = tmp_path / "p.csv"
    f.write_text("OTHER;CHECK_ID;STATUS\nx;iam_root_mfa_enabled;fail\nx;iam_root_mfa_enabled;PASS\n", encoding="utf-8")
    assert prowler.load_prowler_csv(f) == {"iam_root_mfa_enabled": {"FAIL", "PASS"}}


def test_prowler_csv_rejects_other_files(tmp_path):
    f = tmp_path / "p.csv"
    f.write_text("a;b\n1;2\n", encoding="utf-8")
    with pytest.raises(ValueError, match="not a Prowler CSV"):
        prowler.load_prowler_csv(f)


def test_prowler_verdicts():
    results = [row("CS-IAM-001", status="FAIL"), row("CS-IAM-002", status="PASS"), row("CS-IAM-003", status="FAIL"),
               row("CS-IAM-004", status="PASS"), row("CS-IAM-005", status="ERROR")]
    output = {"iam_no_root_access_key": {"FAIL"}, "iam_root_mfa_enabled": {"PASS"}, "iam_avoid_root_usage": {"PASS"},
              "iam_password_policy_minimum_length_14": {"FAIL"}, "iam_password_policy_reuse_24": {"FAIL"}}
    verdicts = {r["check"]: r["verdict"] for r in prowler.compare(results, output)}
    assert verdicts["CS-IAM-001"] == prowler.AGREE_FAIL
    assert verdicts["CS-IAM-002"] == prowler.AGREE_PASS
    assert verdicts["CS-IAM-003"] == prowler.ONLY_CLOUDSENTRY
    assert verdicts["CS-IAM-004"] == prowler.ONLY_PROWLER
    assert verdicts["CS-IAM-005"] == prowler.NOT_COMPARABLE  # our ERROR is never treated as agreement
    assert verdicts["CS-S3-001"] == prowler.NOT_COMPARABLE


def test_prowler_reports_mapped_checks_absent_from_output():
    rows = prowler.compare([row("CS-S3-003", status="PASS")], {"s3_bucket_public_access": {"PASS"}})
    entry = next(r for r in rows if r["check"] == "CS-S3-003")
    assert entry["verdict"] == prowler.AGREE_PASS
    assert entry["absent_from_output"] == ["s3_bucket_public_list_acl", "s3_bucket_public_write_acl"]
