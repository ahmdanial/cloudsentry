"""Scan orchestration: verify identity → collect → evaluate → persist."""

from __future__ import annotations

import logging
import time
from dataclasses import dataclass

import boto3
from sqlalchemy.orm import Session, sessionmaker

from cloudsentry import __version__
from cloudsentry.aws.session import AwsConnectionError, AwsProvider, verify_identity
from cloudsentry.catalogue import Catalogue, load_catalogue
from cloudsentry.collectors import ProgressCallback, collect_all
from cloudsentry.db.models import CheckResultRecord, Scan, ScanErrorRecord, utcnow
from cloudsentry.engine import CheckResult, evaluate
from cloudsentry.risk import apply_context
from cloudsentry.rules import Status
from cloudsentry.scoring import posture_score, status_counts
from cloudsentry.snapshot import Snapshot

logger = logging.getLogger(__name__)

# Collection is the slow part, so it is given most of the progress bar.
_COLLECTION_SHARE = 90


@dataclass
class ScanOutcome:
    snapshot: Snapshot
    results: list[CheckResult]
    duration_ms: int


def run_scan(
    session: boto3.Session,
    account_id: str,
    regions: list[str],
    catalogue: Catalogue | None = None,
    progress: ProgressCallback | None = None,
) -> ScanOutcome:
    """Pure scan pipeline with no database dependency (used by the API and tests)."""
    catalogue = catalogue or load_catalogue()
    started = time.perf_counter()
    snapshot = collect_all(session, account_id, regions, progress)
    results = apply_context(evaluate(snapshot, catalogue))
    return ScanOutcome(snapshot, results, int((time.perf_counter() - started) * 1000))


class ScanService:
    def __init__(self, session_factory: sessionmaker, aws: AwsProvider):
        self.session_factory = session_factory
        self.aws = aws

    def _update_progress(self, scan_id: int, done: int, total: int, message: str) -> None:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            scan.progress = int(_COLLECTION_SHARE * done / max(total, 1))
            scan.progress_message = message[:128]
            db.commit()

    def execute(self, scan_id: int) -> None:
        """Run a stored scan to completion. Never raises; failures are written to the scan row."""
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            if scan is None:
                logger.error("Scan %s not found", scan_id)
                return
            scan.status = "running"
            scan.started_at = utcnow()
            db.commit()
            account = scan.account
            profile, expected_account, regions = account.profile_name, account.aws_account_id, list(scan.regions)

        try:
            session = self.aws.create_session(profile)
            identity = verify_identity(session)
            if identity.account_id != expected_account:
                # Prevents results being stored against the wrong account if the profile changed.
                raise AwsConnectionError(
                    f"Profile '{profile}' now resolves to account {identity.account_id}, "
                    f"expected {expected_account}"
                )
            with self.session_factory() as db:
                db.get(Scan, scan_id).caller_arn = identity.arn
                db.commit()

            outcome = run_scan(
                session, expected_account, regions,
                progress=lambda done, total, msg: self._update_progress(scan_id, done, total, msg),
            )
            self._store(scan_id, outcome)
        except AwsConnectionError as exc:
            self._fail(scan_id, str(exc))
        except Exception:
            logger.exception("Scan %s failed", scan_id)
            self._fail(scan_id, "Internal error during scan (see server log)")

    def _store(self, scan_id: int, outcome: ScanOutcome) -> None:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            db.add_all(
                CheckResultRecord(
                    scan_id=scan_id, check_id=r.check_id, status=r.status.value, severity=r.severity, severity_reason=r.severity_reason,
                    region=r.region, resource_type=r.resource_type, resource_id=r.resource_id,
                    message=r.message, evidence=r.evidence,
                )
                for r in outcome.results
            )
            db.add_all(
                ScanErrorRecord(scan_id=scan_id, service=e.service, region=e.region, api_call=e.api_call,
                                error_code=e.error_code, message=e.message[:2000])
                for e in outcome.snapshot.errors
            )
            catalogue = load_catalogue()
            counts = status_counts(r.status for r in outcome.results)
            scan.count_pass = counts[Status.PASS]
            scan.count_fail = counts[Status.FAIL]
            scan.count_error = counts[Status.ERROR]
            scan.count_na = counts[Status.NOT_APPLICABLE]
            scan.posture_score = posture_score(
                (r.status, r.severity or catalogue.checks[r.check_id].severity) for r in outcome.results
            )
            scan.status = "partial" if counts[Status.ERROR] or outcome.snapshot.errors else "completed"
            scan.progress = 100
            scan.progress_message = "Scan complete"
            scan.finished_at = utcnow()
            scan.duration_ms = outcome.duration_ms
            db.commit()

    def _fail(self, scan_id: int, reason: str) -> None:
        with self.session_factory() as db:
            scan = db.get(Scan, scan_id)
            scan.status = "failed"
            scan.failure_reason = reason
            scan.finished_at = utcnow()
            db.commit()


def recover_interrupted_scans(db: Session) -> int:
    """Mark scans left 'pending'/'running' by a previous process as failed."""
    stale = db.query(Scan).filter(Scan.status.in_(("pending", "running"))).all()
    for scan in stale:
        scan.status = "failed"
        scan.failure_reason = "Interrupted: CloudSentry was restarted during the scan"
        scan.finished_at = utcnow()
    db.commit()
    return len(stale)


ENGINE_VERSION = __version__
