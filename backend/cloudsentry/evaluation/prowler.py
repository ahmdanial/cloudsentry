"""Comparison with Prowler, the open-source baseline for cross-validating results (Phase 7).

The Prowler check names come from Prowler's own CIS v3.0 mapping
(prowler/compliance/aws/cis_3.0_aws.json) and service directories, read 2026-11-04.
Check names can change between Prowler versions, so a mapped name absent from the
output is reported rather than treated as a pass.

The two tools do not draw identical boundaries (for example, Prowler's port 22 check
covers IPv4 and IPv6 while CS-NET-001/002 separate them), so a disagreement is a prompt
to investigate, not automatically an error in either tool.
"""

from __future__ import annotations

import csv
from collections import defaultdict
from pathlib import Path
from typing import Any

_SG = "ec2_securitygroup_allow_ingress_from_internet_to_"

PROWLER_CHECKS: dict[str, tuple[str, ...]] = {
    "CS-IAM-001": ("iam_no_root_access_key",),
    "CS-IAM-002": ("iam_root_mfa_enabled",),
    "CS-IAM-003": ("iam_avoid_root_usage",),
    "CS-IAM-004": ("iam_password_policy_minimum_length_14",),
    "CS-IAM-005": ("iam_password_policy_reuse_24",),
    "CS-IAM-006": ("iam_user_mfa_enabled_console_access",),
    "CS-IAM-007": ("iam_user_accesskey_unused", "iam_user_console_access_unused"),
    "CS-IAM-008": ("iam_user_two_active_access_key",),
    "CS-IAM-009": ("iam_rotate_access_key_90_days",),
    "CS-IAM-010": ("iam_policy_attached_only_to_group_or_roles",),
    "CS-IAM-011": ("iam_customer_attached_policy_no_administrative_privileges",),
    "CS-S3-001": ("s3_account_level_public_access_blocks",),
    "CS-S3-002": ("s3_bucket_level_public_access_block",),
    "CS-S3-003": ("s3_bucket_public_access", "s3_bucket_public_list_acl", "s3_bucket_public_write_acl"),
    "CS-S3-004": ("s3_bucket_public_access", "s3_bucket_policy_public_write_access"),
    "CS-S3-005": ("s3_bucket_secure_transport_policy",),
    "CS-S3-007": ("s3_bucket_object_versioning",),
    "CS-EBS-001": ("ec2_ebs_default_encryption",),
    "CS-RDS-001": ("rds_instance_no_public_access",),
    "CS-RDS-002": ("rds_instance_storage_encrypted",),
    "CS-NET-001": (f"{_SG}tcp_port_22", f"{_SG}tcp_port_3389", f"{_SG}all_ports"),
    "CS-NET-002": (f"{_SG}tcp_port_22", f"{_SG}tcp_port_3389", f"{_SG}all_ports"),
    "CS-NET-003": ("ec2_networkacl_allow_ingress_tcp_port_22", "ec2_networkacl_allow_ingress_tcp_port_3389",
                   "ec2_networkacl_allow_ingress_any_port"),
    "CS-NET-004": ("ec2_securitygroup_default_restrict_traffic",),
    "CS-NET-005": (f"{_SG}all_ports",),
    "CS-NET-006": (f"{_SG}tcp_port_mysql_3306", f"{_SG}tcp_port_postgres_5432", f"{_SG}tcp_port_sql_server_1433_1434",
                   f"{_SG}tcp_port_oracle_1521_2483", f"{_SG}tcp_port_redis_6379", f"{_SG}tcp_port_mongodb_27017_27018",
                   f"{_SG}tcp_port_elasticsearch_kibana_9200_9300_5601"),
    "CS-NET-007": ("ec2_instance_imdsv2_enabled",),
    "CS-NET-008": ("vpc_flow_logs_enabled",),
    "CS-LOG-001": ("cloudtrail_multi_region_enabled",),
    "CS-LOG-002": ("cloudtrail_log_file_validation_enabled",),
    "CS-LOG-004": ("cloudtrail_kms_encryption_enabled",),
    "CS-KMS-001": ("kms_cmk_rotation_enabled",),
}

AGREE_FAIL, AGREE_PASS = "Both FAIL", "Both PASS"
ONLY_CLOUDSENTRY, ONLY_PROWLER = "CloudSentry FAIL only", "Prowler FAIL only"
NOT_COMPARABLE = "Not comparable"


def load_prowler_csv(path: Path) -> dict[str, set[str]]:
    """Return the set of statuses per Prowler check from its semicolon-separated CSV output."""
    statuses: dict[str, set[str]] = defaultdict(set)
    with path.open(encoding="utf-8", newline="") as handle:
        reader = csv.DictReader(handle, delimiter=";")
        missing = {"CHECK_ID", "STATUS"} - set(reader.fieldnames or [])
        if missing:
            raise ValueError(f"{path.name} is not a Prowler CSV: missing columns {sorted(missing)}")
        for row in reader:
            statuses[row["CHECK_ID"]].add(row["STATUS"].upper())
    return statuses


def _cloudsentry_status(check_id: str, results: list[dict[str, Any]]) -> str:
    statuses = {r["status"] for r in results if r["check_id"] == check_id}
    for status in ("FAIL", "ERROR", "PASS"):
        if status in statuses:
            return status
    return "NOT_APPLICABLE"


def _prowler_status(check_ids: tuple[str, ...], prowler: dict[str, set[str]]) -> tuple[str, list[str]]:
    found = [c for c in check_ids if c in prowler]
    absent = [c for c in check_ids if c not in prowler]
    statuses = set().union(*(prowler[c] for c in found)) if found else set()
    if "FAIL" in statuses:
        return "FAIL", absent
    if "PASS" in statuses:
        return "PASS", absent
    return "NO_RESULT", absent


def compare(results: list[dict[str, Any]], prowler: dict[str, set[str]]) -> list[dict[str, Any]]:
    rows = []
    for check_id, prowler_ids in sorted(PROWLER_CHECKS.items()):
        ours = _cloudsentry_status(check_id, results)
        theirs, absent = _prowler_status(prowler_ids, prowler)
        if ours == "FAIL" and theirs == "FAIL":
            verdict = AGREE_FAIL
        elif ours == "PASS" and theirs == "PASS":
            verdict = AGREE_PASS
        elif ours == "FAIL" and theirs == "PASS":
            verdict = ONLY_CLOUDSENTRY
        elif ours == "PASS" and theirs == "FAIL":
            verdict = ONLY_PROWLER
        else:
            verdict = NOT_COMPARABLE
        rows.append({"check": check_id, "cloudsentry": ours, "prowler": theirs, "verdict": verdict,
                     "absent_from_output": absent})
    return rows


def render_markdown(scan_id: int, rows: list[dict[str, Any]], environment: str) -> str:
    comparable = [r for r in rows if r["verdict"] != NOT_COMPARABLE]
    agreed = [r for r in comparable if r["verdict"] in (AGREE_FAIL, AGREE_PASS)]
    share = f"{len(agreed) / len(comparable) * 100:.1f}%" if comparable else "n/a"
    lines = [f"# CloudSentry vs Prowler: scan {scan_id}", ""]
    if environment != "aws":
        lines += ["> **TOOL VALIDATION ONLY. Not a comparison on real AWS.**", ""]
    lines += [f"Check-level agreement: **{len(agreed)} of {len(comparable)} comparable checks ({share})**. "
              f"{len(rows) - len(comparable)} checks were not comparable. Compared at check level: a check "
              "counts as FAIL if any resource failed.", "",
              "| Check | CloudSentry | Prowler | Verdict | Mapped Prowler checks absent from output |",
              "|---|---|---|---|---|"]
    lines += [f"| {r['check']} | {r['cloudsentry']} | {r['prowler']} | {r['verdict']} | "
              f"{', '.join(r['absent_from_output']) or '–'} |" for r in rows]
    return "\n".join(lines) + "\n"
