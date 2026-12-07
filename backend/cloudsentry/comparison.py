"""Scan comparison: what changed in an account since its previous scan.

A finding is identified by (check ID, region, resource ID). Comparing a scan with the
account's previous finished scan sorts every finding that failed in either scan into:

- **new**: fails now, but did not fail in the previous scan (it passed, did not exist,
  was not applicable, or could not be evaluated: ``previous_status`` says which);
- **fixed**: failed before and **passes** now;
- **still failing**: failed in both scans;
- **not re-checked**: failed before and is ERROR now. It is *not* counted as fixed,
  because an error is never treated as a pass;
- **no longer reported**: failed before and has no result now. The resource may have
  been deleted, or its region was not scanned this time. It is not counted as fixed either.

Scores are compared as well: the posture score and each framework's compliance score.
Caveats are returned when the two scans are not like for like (different regions or a
different check catalogue), so a change in score is not over-interpreted.
"""

from __future__ import annotations

from sqlalchemy.orm import Session

from cloudsentry.catalogue import SEVERITIES, Catalogue
from cloudsentry.compliance import framework_coverage
from cloudsentry.db.models import CheckResultRecord, Scan
from cloudsentry.rules import Status
from cloudsentry.summary import scan_results

FINISHED = ("completed", "partial")
FAIL, PASS, ERROR = Status.FAIL.value, Status.PASS.value, Status.ERROR.value
Key = tuple[str, str, str]


def previous_scan(db: Session, scan: Scan) -> Scan | None:
    """The account's most recent finished scan before ``scan``."""
    return (db.query(Scan)
            .filter(Scan.account_id == scan.account_id, Scan.id < scan.id, Scan.status.in_(FINISHED))
            .order_by(Scan.id.desc())
            .first())


def _key(row: CheckResultRecord) -> Key:
    return row.check_id, row.region, row.resource_id


def _change(previous: float | None, current: float | None) -> float | None:
    if previous is None or current is None:
        return None
    return round(current - previous, 1)


def _scan_ref(scan: Scan) -> dict:
    return {"id": scan.id, "finished_at": scan.finished_at, "posture_score": scan.posture_score,
            "regions": list(scan.regions), "count_fail": scan.count_fail}


def compare_scans(db: Session, scan: Scan, catalogue: Catalogue) -> dict:
    current_rows = scan_results(db, scan.id)
    previous = previous_scan(db, scan)
    result: dict = {"scan": _scan_ref(scan), "previous": None, "posture_change": None, "frameworks": [],
                    "counts": {"new": 0, "fixed": 0, "still_failing": 0, "not_rechecked": 0, "no_longer_reported": 0},
                    "new": [], "fixed": [], "not_rechecked": [], "no_longer_reported": [], "caveats": []}
    if previous is None:
        return result

    previous_rows = scan_results(db, previous.id)
    now = {_key(r): r for r in current_rows}
    before = {_key(r): r for r in previous_rows}
    order = {s: i for i, s in enumerate(SEVERITIES)}

    def item(row: CheckResultRecord, previous_status: str | None, current_status: str | None,
             current_id: int | None) -> dict:
        meta = catalogue.checks.get(row.check_id)
        return {"check_id": row.check_id, "title": meta.title if meta else row.check_id,
                "severity": row.severity or (meta.severity if meta else None), "region": row.region,
                "resource_type": row.resource_type, "resource_id": row.resource_id,
                "previous_status": previous_status, "current_status": current_status, "result_id": current_id}

    still_failing = 0
    for key, row in now.items():
        if row.status != FAIL:
            continue
        old = before.get(key)
        if old is not None and old.status == FAIL:
            still_failing += 1
        else:
            result["new"].append(item(row, old.status if old else None, FAIL, row.id))
    for key, old in before.items():
        if old.status != FAIL:
            continue
        row = now.get(key)
        if row is None:
            result["no_longer_reported"].append(item(old, FAIL, None, None))
        elif row.status == PASS:
            result["fixed"].append(item(old, FAIL, PASS, row.id))
        elif row.status == ERROR:
            result["not_rechecked"].append(item(old, FAIL, ERROR, row.id))
        # FAIL -> FAIL is counted above; FAIL -> NOT_APPLICABLE means the check no longer applies
        elif row.status != FAIL:
            result["no_longer_reported"].append(item(old, FAIL, row.status, row.id))

    for name in ("new", "fixed", "not_rechecked", "no_longer_reported"):
        result[name].sort(key=lambda i: (order.get(i["severity"], len(order)), i["check_id"], i["resource_id"]))
        result["counts"][name] = len(result[name])
    result["counts"]["still_failing"] = still_failing

    result["previous"] = _scan_ref(previous)
    result["posture_change"] = _change(previous.posture_score, scan.posture_score)
    before_scores = {f["framework"]: f for f in framework_coverage(
        catalogue, ((r.check_id, r.status) for r in previous_rows))["frameworks"]}
    for fw in framework_coverage(catalogue, ((r.check_id, r.status) for r in current_rows))["frameworks"]:
        old_score = before_scores.get(fw["framework"], {}).get("score_percent")
        result["frameworks"].append({"framework": fw["framework"], "label": fw["label"],
                                     "previous": old_score, "current": fw["score_percent"],
                                     "change": _change(old_score, fw["score_percent"])})

    if set(previous.regions) != set(scan.regions):
        result["caveats"].append(
            f"The scans covered different regions ({', '.join(previous.regions)} before, {', '.join(scan.regions)} "
            "now), so some changes come from the change of scope, not from changes in the account.")
    if previous.catalogue_version != scan.catalogue_version:
        result["caveats"].append(
            f"The check catalogue changed between the scans ({previous.catalogue_version} to "
            f"{scan.catalogue_version}), so new or removed checks also affect the comparison.")
    if scan.count_error or previous.count_error:
        result["caveats"].append(
            "At least one of the scans has ERROR results. Those checks are not counted as fixed or passed.")
    return result
