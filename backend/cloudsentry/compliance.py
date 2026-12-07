"""Framework coverage: aggregates check results per framework control.

These figures show how the assessed technical configuration lines up with
framework controls. They are not a certification, audit opinion or formal
assessment against CIS, ISO/IEC 27001 or NIST CSF (SR-10).
"""

from __future__ import annotations

import re
from collections import defaultdict
from typing import Iterable

from cloudsentry.catalogue import Catalogue

DISCLAIMER = (
    "Framework mappings show how the assessed AWS configuration lines up with selected controls. "
    "They are not a certification, audit opinion or formal assessment against the CIS AWS Foundations "
    "Benchmark, ISO/IEC 27001 or the NIST Cybersecurity Framework. Many controls also have "
    "organisational and procedural requirements that an automated tool cannot assess."
)

FRAMEWORK_LABELS = {
    "CIS_AWS_3.0.0": "CIS AWS Foundations Benchmark v3.0.0",
    "NIST_CSF_2.0": "NIST Cybersecurity Framework 2.0",
    "ISO27001_2022": "ISO/IEC 27001:2022 Annex A",
}

# Control status, in order of precedence.
FAILED, INCOMPLETE, PASSED, NOT_APPLICABLE, NOT_ASSESSED = (
    "Failed", "Incomplete", "Passed", "Not applicable", "Not assessed")


def _natural_key(control_id: str) -> list:
    return [int(p) if p.isdigit() else p for p in re.split(r"(\d+)", control_id)]


def check_statuses(results: Iterable[tuple[str, str]]) -> dict[str, str]:
    """Collapse per-resource results to one status per check: FAIL > ERROR > PASS > NOT_APPLICABLE."""
    rank = {"FAIL": 3, "ERROR": 2, "PASS": 1, "NOT_APPLICABLE": 0}
    best: dict[str, str] = {}
    for check_id, status in results:
        if check_id not in best or rank[status] > rank[best[check_id]]:
            best[check_id] = status
    return best


def _control_status(statuses: list[str]) -> str:
    if not statuses:
        return NOT_ASSESSED
    if "FAIL" in statuses:
        return FAILED
    if "ERROR" in statuses:
        return INCOMPLETE
    if "PASS" in statuses:
        return PASSED
    return NOT_APPLICABLE


def compliance_percent(summary: dict[str, int]) -> float | None:
    """Share of assessed controls that passed: Passed / (Passed + Failed), as a percentage.

    Only controls with a definite result count. Incomplete controls (a mapped check returned
    ERROR) are reported separately and never counted as passed; Not applicable and Not assessed
    controls are excluded. Returns None when no control could be assessed. This is a mapping
    indicator for the assessed controls, not a certification or audit score (SR-10).
    """
    assessed = summary[PASSED] + summary[FAILED]
    if assessed == 0:
        return None
    return round(100 * summary[PASSED] / assessed, 1)


def framework_coverage(catalogue: Catalogue, results: Iterable[tuple[str, str]]) -> dict:
    """``results`` are (check_id, status) pairs from one scan."""
    per_check = check_statuses(results)
    mapped: dict[tuple[str, str], list[str]] = defaultdict(list)
    for meta in catalogue.checks.values():
        for m in meta.mappings:
            mapped[(m.framework, m.control_id)].append(meta.id)

    frameworks = []
    for framework, controls in catalogue.controls.items():
        rows = []
        for control_id in sorted(controls, key=_natural_key):
            check_ids = sorted(mapped.get((framework, control_id), []))
            rows.append({
                "control_id": control_id,
                "title": controls[control_id],
                "status": _control_status([per_check[c] for c in check_ids if c in per_check]),
                "checks": [{"check_id": c, "status": per_check.get(c, "NOT_RUN")} for c in check_ids],
            })
        summary = {s: sum(1 for r in rows if r["status"] == s)
                   for s in (FAILED, INCOMPLETE, PASSED, NOT_APPLICABLE, NOT_ASSESSED)}
        frameworks.append({
            "framework": framework,
            "label": FRAMEWORK_LABELS.get(framework, framework),
            "summary": summary,
            "score_percent": compliance_percent(summary),
            "controls": rows,
        })
    return {"disclaimer": DISCLAIMER, "frameworks": frameworks}
