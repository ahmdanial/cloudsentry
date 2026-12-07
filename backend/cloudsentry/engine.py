"""Rule engine: evaluates every catalogued check against a snapshot."""

from __future__ import annotations

import logging
from dataclasses import dataclass, field
from typing import Any

import cloudsentry.checks  # noqa: F401  (registers checks)
from cloudsentry.catalogue import Catalogue, CatalogueError, CheckMeta
from cloudsentry.rules import CheckFunc, Finding, Status, registered_checks
from cloudsentry.snapshot import GLOBAL, DatasetUnavailable, Snapshot

logger = logging.getLogger(__name__)


@dataclass
class CheckResult:
    check_id: str
    status: Status
    region: str
    resource_type: str
    resource_id: str
    message: str
    evidence: dict[str, Any] = field(default_factory=dict)
    severity: str | None = None  # final severity, set for FAIL only
    severity_reason: str | None = None  # why it differs from the catalogue default, if it does


def validate_registry(catalogue: Catalogue, registry: dict[str, CheckFunc] | None = None) -> None:
    """Fail fast if code and catalogue disagree, so no result is untraceable."""
    registry = registered_checks() if registry is None else registry
    missing_meta = sorted(set(registry) - set(catalogue.checks))
    missing_code = sorted(set(catalogue.checks) - set(registry))
    if missing_meta or missing_code:
        raise CatalogueError(
            f"Check registry and catalogue disagree. Registered without catalogue entry: {missing_meta}; "
            f"catalogued without implementation: {missing_code}"
        )


def _run_check(meta: CheckMeta, fn: CheckFunc, snapshot: Snapshot, region: str) -> list[Finding]:
    try:
        return list(fn(snapshot, region))
    except DatasetUnavailable as exc:
        return [Finding.error("*", exc.error)]
    except Exception:  # a bug in one check must not abort the scan
        logger.exception("Check %s failed in %s", meta.id, region)
        return [Finding(Status.ERROR, "*", "Internal error while evaluating this check (see server log)")]


def evaluate(
    snapshot: Snapshot, catalogue: Catalogue, registry: dict[str, CheckFunc] | None = None
) -> list[CheckResult]:
    registry = registered_checks() if registry is None else registry
    validate_registry(catalogue, registry)

    results: list[CheckResult] = []
    for meta in catalogue.checks.values():
        regions = [GLOBAL] if meta.scope == "global" else snapshot.regions
        for region in regions:
            findings = _run_check(meta, registry[meta.id], snapshot, region)
            if not findings:
                findings = [Finding(Status.NOT_APPLICABLE, "-", "No in-scope resources found")]
            for f in findings:
                results.append(
                    CheckResult(
                        check_id=meta.id,
                        status=f.status,
                        region=region,
                        resource_type=f.resource_type or meta.resource_type,
                        resource_id=f.resource_id,
                        message=f.message,
                        evidence=f.evidence,
                        severity=meta.severity if f.status is Status.FAIL else None,
                    )
                )
    return results
