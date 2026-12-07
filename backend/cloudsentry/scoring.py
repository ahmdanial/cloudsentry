"""Posture score (see docs/03-architecture-and-database.md §4).

score = 100 × (1 − Σ weight × FAIL / Σ weight × (PASS + FAIL))

ERROR and NOT_APPLICABLE results are excluded. The score is a relative
indicator for one account over time, not a compliance percentage.
"""

from __future__ import annotations

from collections import Counter
from typing import Iterable

from cloudsentry.rules import Status

SEVERITY_WEIGHTS = {"Critical": 10, "High": 5, "Medium": 2, "Low": 1}


def posture_score(results: Iterable[tuple[Status, str]]) -> float | None:
    """``results`` are (status, catalogue severity) pairs. Returns None if nothing was evaluated."""
    evaluated = failed = 0
    for status, severity in results:
        if status not in (Status.PASS, Status.FAIL):
            continue
        weight = SEVERITY_WEIGHTS[severity]
        evaluated += weight
        if status is Status.FAIL:
            failed += weight
    if evaluated == 0:
        return None
    return round(100 * (1 - failed / evaluated), 1)


def status_counts(statuses: Iterable[Status]) -> dict[Status, int]:
    counts = Counter(statuses)
    return {status: counts.get(status, 0) for status in Status}
