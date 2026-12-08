"""FastAPI application: REST API for accounts, scans, results and the check catalogue."""

from __future__ import annotations

import logging
from typing import Iterator

from fastapi import BackgroundTasks, Depends, FastAPI, HTTPException, Query, Request, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.middleware.trustedhost import TrustedHostMiddleware
from fastapi.responses import FileResponse, HTMLResponse, Response
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from cloudsentry import __version__
from cloudsentry.api.schemas import (
    AccountCreate, AccountOut, CheckOut, MappingOut, ReportOut, ResultOut, RiskAcceptanceCreate,
    RiskAcceptanceOut, ScanCreate, ScanErrorOut, ScanOut,
)
from cloudsentry.aws.session import AwsConnectionError, AwsProvider, verify_identity
from cloudsentry.catalogue import SEVERITIES, Catalogue, load_catalogue
from cloudsentry.comparison import compare_scans
from cloudsentry.compliance import framework_coverage
from cloudsentry.config import Settings, load_settings
from cloudsentry.db import init_db, make_engine
from cloudsentry.db.models import (
    AwsAccount, CheckResultRecord, Report, RiskAcceptance, Scan, ScanErrorRecord,
)
from cloudsentry.engine import validate_registry
from cloudsentry.reports import build_context, generate_report, render_html
from cloudsentry.reports.pdf import render_pdf
from cloudsentry.rules import Status
from cloudsentry.scanner import ENGINE_VERSION, ScanService, recover_interrupted_scans
from cloudsentry.summary import accepted_keys, build_summary, classify_scan_error, scan_results

REPORT_HEADERS = {
    # Reports contain resource names from the scanned account: forbid scripts and remote loads.
    "Content-Security-Policy": "default-src 'none'; style-src 'unsafe-inline'; img-src data:",
    "X-Content-Type-Options": "nosniff",
}

logger = logging.getLogger(__name__)


def create_app(settings: Settings | None = None, aws: AwsProvider | None = None) -> FastAPI:
    settings = settings or load_settings()
    aws = aws or AwsProvider()
    catalogue = load_catalogue()
    validate_registry(catalogue)  # refuse to start with untraceable checks

    session_factory = init_db(make_engine(settings.database_url))
    with session_factory() as db:
        recovered = recover_interrupted_scans(db)
        if recovered:
            logger.warning("Marked %d interrupted scan(s) as failed", recovered)

    app = FastAPI(title="CloudSentry API", version=__version__)
    app.add_middleware(TrustedHostMiddleware, allowed_hosts=list(settings.allowed_hosts))
    app.add_middleware(
        CORSMiddleware,
        allow_origins=list(settings.cors_origins),
        allow_methods=["GET", "POST", "DELETE"],
        allow_headers=["Content-Type"],
    )
    app.state.aws = aws
    app.state.catalogue = catalogue
    app.state.session_factory = session_factory
    app.state.scan_service = ScanService(session_factory, aws)

    def get_db(request: Request) -> Iterator[Session]:
        with request.app.state.session_factory() as db:
            yield db

    def _validate_regions(regions: list[str]) -> list[str]:
        known = set(aws.available_regions())
        unknown = sorted(set(regions) - known)
        if unknown:
            raise HTTPException(422, f"Unknown AWS region(s): {unknown}")
        return list(dict.fromkeys(regions))  # de-duplicate, keep order

    # ── meta ──────────────────────────────────────────────────────────────────
    @app.get("/api/health")
    def health() -> dict[str, str | bool]:
        return {"status": "ok", "version": __version__, "catalogue_version": catalogue.version,
                "demo": settings.demo}

    @app.get("/api/profiles")
    def profiles() -> list[str]:
        return aws.available_profiles()

    @app.get("/api/regions")
    def regions() -> list[str]:
        return aws.available_regions()

    @app.get("/api/checks", response_model=list[CheckOut])
    def checks() -> list[CheckOut]:
        return [_check_out(catalogue, cid) for cid in catalogue.checks]

    # ── accounts ──────────────────────────────────────────────────────────────
    @app.post("/api/accounts", response_model=AccountOut, status_code=status.HTTP_201_CREATED)
    def create_account(body: AccountCreate, db: Session = Depends(get_db)) -> AwsAccount:
        if body.profile_name not in aws.available_profiles():
            raise HTTPException(422, "Unknown AWS profile name")
        regions = _validate_regions(body.default_regions)
        try:
            identity = verify_identity(aws.create_session(body.profile_name))
        except AwsConnectionError as exc:
            raise HTTPException(status.HTTP_400_BAD_REQUEST, str(exc)) from exc
        account = AwsAccount(
            display_name=body.display_name, aws_account_id=identity.account_id,
            profile_name=body.profile_name, default_regions=regions,
        )
        db.add(account)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status.HTTP_409_CONFLICT, "This account and profile are already registered") from exc
        return account

    @app.get("/api/accounts", response_model=list[AccountOut])
    def list_accounts(db: Session = Depends(get_db)) -> list[AwsAccount]:
        return db.query(AwsAccount).order_by(AwsAccount.id).all()

    @app.delete("/api/accounts/{account_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_account(account_id: int, db: Session = Depends(get_db)) -> None:
        account = db.get(AwsAccount, account_id)
        if account is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
        db.delete(account)
        db.commit()

    # ── scans ─────────────────────────────────────────────────────────────────
    @app.post("/api/scans", response_model=ScanOut, status_code=status.HTTP_202_ACCEPTED)
    def start_scan(body: ScanCreate, background: BackgroundTasks, db: Session = Depends(get_db)) -> Scan:
        account = db.get(AwsAccount, body.account_id)
        if account is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
        active = db.query(Scan).filter(Scan.account_id == account.id, Scan.status.in_(("pending", "running"))).first()
        if active:
            raise HTTPException(status.HTTP_409_CONFLICT, f"Scan {active.id} is already in progress for this account")
        regions = _validate_regions(body.regions or account.default_regions)
        scan = Scan(account_id=account.id, regions=regions, engine_version=ENGINE_VERSION,
                    catalogue_version=catalogue.version)
        db.add(scan)
        db.commit()
        background.add_task(app.state.scan_service.execute, scan.id)
        return scan

    @app.get("/api/scans", response_model=list[ScanOut])
    def list_scans(account_id: int | None = None, db: Session = Depends(get_db)) -> list[Scan]:
        query = db.query(Scan)
        if account_id is not None:
            query = query.filter(Scan.account_id == account_id)
        return query.order_by(Scan.id.desc()).limit(200).all()

    def _get_scan(db: Session, scan_id: int) -> Scan:
        scan = db.get(Scan, scan_id)
        if scan is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Scan not found")
        return scan

    @app.get("/api/scans/{scan_id}", response_model=ScanOut)
    def get_scan(scan_id: int, db: Session = Depends(get_db)) -> Scan:
        return _get_scan(db, scan_id)

    @app.get("/api/scans/{scan_id}/results", response_model=list[ResultOut])
    def get_results(
        scan_id: int,
        db: Session = Depends(get_db),
        status_: Status | None = Query(default=None, alias="status"),
        severity: str | None = Query(default=None),
        category: str | None = Query(default=None),
        region: str | None = Query(default=None, max_length=32),
        check_id: str | None = Query(default=None, max_length=32),
        limit: int = Query(default=500, ge=1, le=2000),
        offset: int = Query(default=0, ge=0),
    ) -> list[ResultOut]:
        if severity is not None and severity not in SEVERITIES:
            raise HTTPException(422, f"severity must be one of {SEVERITIES}")
        query = db.query(CheckResultRecord).filter(CheckResultRecord.scan_id == scan_id)
        if status_ is not None:
            query = query.filter(CheckResultRecord.status == status_.value)
        if severity is not None:
            query = query.filter(CheckResultRecord.severity == severity)
        if region is not None:
            query = query.filter(CheckResultRecord.region == region)
        if check_id is not None:
            query = query.filter(CheckResultRecord.check_id == check_id)
        if category is not None:
            ids = [cid for cid, meta in catalogue.checks.items() if meta.category == category]
            query = query.filter(CheckResultRecord.check_id.in_(ids))
        scan = _get_scan(db, scan_id)
        accepted = accepted_keys(db, scan.account_id)
        rows = query.order_by(CheckResultRecord.id).offset(offset).limit(limit).all()
        return [_result_out(catalogue, row, accepted) for row in rows]

    @app.get("/api/scans/{scan_id}/errors", response_model=list[ScanErrorOut])
    def get_errors(scan_id: int, db: Session = Depends(get_db)) -> list[ScanErrorOut]:
        _get_scan(db, scan_id)
        rows = db.query(ScanErrorRecord).filter(ScanErrorRecord.scan_id == scan_id).all()
        return [
            ScanErrorOut(service=e.service, region=e.region, api_call=e.api_call, error_code=e.error_code,
                         message=e.message, **classify_scan_error(e.error_code, e.message))
            for e in rows
        ]

    @app.get("/api/scans/{scan_id}/summary")
    def get_summary(scan_id: int, db: Session = Depends(get_db)) -> dict:
        scan = _get_scan(db, scan_id)
        return build_summary(scan, scan_results(db, scan_id), catalogue, accepted_keys(db, scan.account_id))

    @app.get("/api/scans/{scan_id}/compliance")
    def get_compliance(scan_id: int, db: Session = Depends(get_db)) -> dict:
        _get_scan(db, scan_id)
        return framework_coverage(catalogue, ((r.check_id, r.status) for r in scan_results(db, scan_id)))

    @app.get("/api/scans/{scan_id}/comparison")
    def get_comparison(scan_id: int, db: Session = Depends(get_db)) -> dict:
        """What changed since the account's previous finished scan (new, fixed and other findings)."""
        scan = _get_scan(db, scan_id)
        if scan.status not in ("completed", "partial"):
            raise HTTPException(status.HTTP_409_CONFLICT, "Only finished scans can be compared")
        return compare_scans(db, scan, catalogue)

    # ── risk acceptance (FR-18) ───────────────────────────────────────────────
    @app.get("/api/risk-acceptances", response_model=list[RiskAcceptanceOut])
    def list_acceptances(account_id: int, db: Session = Depends(get_db)) -> list[RiskAcceptance]:
        return db.query(RiskAcceptance).filter(RiskAcceptance.account_id == account_id).all()

    @app.post("/api/risk-acceptances", response_model=RiskAcceptanceOut, status_code=status.HTTP_201_CREATED)
    def create_acceptance(body: RiskAcceptanceCreate, db: Session = Depends(get_db)) -> RiskAcceptance:
        if db.get(AwsAccount, body.account_id) is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Account not found")
        if body.check_id not in catalogue.checks:
            raise HTTPException(422, "Unknown check ID")
        acceptance = RiskAcceptance(**body.model_dump())
        db.add(acceptance)
        try:
            db.commit()
        except IntegrityError as exc:
            db.rollback()
            raise HTTPException(status.HTTP_409_CONFLICT, "This finding is already risk-accepted") from exc
        return acceptance

    @app.delete("/api/risk-acceptances/{acceptance_id}", status_code=status.HTTP_204_NO_CONTENT)
    def delete_acceptance(acceptance_id: int, db: Session = Depends(get_db)) -> None:
        acceptance = db.get(RiskAcceptance, acceptance_id)
        if acceptance is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Risk acceptance not found")
        db.delete(acceptance)
        db.commit()

    # ── reports ───────────────────────────────────────────────────────────────
    reports_dir = settings.data_dir / "reports"

    def _finished_scan(db: Session, scan_id: int) -> Scan:
        scan = _get_scan(db, scan_id)
        if scan.status not in ("completed", "partial"):
            raise HTTPException(status.HTTP_409_CONFLICT, "Reports can only be generated for finished scans")
        return scan

    @app.get("/api/scans/{scan_id}/report", response_class=HTMLResponse)
    def preview_report(scan_id: int, db: Session = Depends(get_db)) -> HTMLResponse:
        scan = _finished_scan(db, scan_id)
        return HTMLResponse(render_html(build_context(db, scan, catalogue, settings.demo)), headers=REPORT_HEADERS)

    @app.get("/api/scans/{scan_id}/report.pdf", response_class=Response,
             responses={200: {"content": {"application/pdf": {}}}})
    def download_pdf_report(scan_id: int, db: Session = Depends(get_db)) -> Response:
        scan = _finished_scan(db, scan_id)
        pdf = render_pdf(build_context(db, scan, catalogue, settings.demo))
        return Response(pdf, media_type="application/pdf", headers={
            "Content-Disposition": f'attachment; filename="cloudsentry-scan-{scan.id}.pdf"',
            "X-Content-Type-Options": "nosniff",
            "Cache-Control": "no-store",
        })

    @app.post("/api/scans/{scan_id}/reports", response_model=ReportOut, status_code=status.HTTP_201_CREATED)
    def create_report(scan_id: int, db: Session = Depends(get_db)) -> Report:
        return generate_report(db, _finished_scan(db, scan_id), catalogue, reports_dir, settings.demo)

    @app.get("/api/scans/{scan_id}/reports", response_model=list[ReportOut])
    def list_reports(scan_id: int, db: Session = Depends(get_db)) -> list[Report]:
        _get_scan(db, scan_id)
        return db.query(Report).filter(Report.scan_id == scan_id).order_by(Report.id.desc()).all()

    @app.get("/api/reports/{report_id}/download")
    def download_report(report_id: int, db: Session = Depends(get_db)) -> FileResponse:
        report = db.get(Report, report_id)
        if report is None:
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Report not found")
        # The path is built from the stored file name only, never from user input.
        path = (reports_dir / report.file_name).resolve()
        if path.parent != reports_dir.resolve() or not path.is_file():
            raise HTTPException(status.HTTP_404_NOT_FOUND, "Report file is missing")
        return FileResponse(path, media_type="text/html", filename=report.file_name, headers=REPORT_HEADERS)

    return app


def _check_out(catalogue: Catalogue, check_id: str) -> CheckOut:
    meta = catalogue.checks[check_id]
    return CheckOut(
        id=meta.id, title=meta.title, category=meta.category, service=meta.service, scope=meta.scope,
        resource_type=meta.resource_type, severity=meta.severity, description=meta.description,
        rationale=meta.rationale, remediation_text=meta.remediation_text, remediation_cli=meta.remediation_cli,
        references=list(meta.references), cis_extension=meta.cis_extension,
        mappings=[MappingOut(**vars(m)) for m in meta.mappings],
    )


def _result_out(catalogue: Catalogue, row: CheckResultRecord, accepted: set[tuple[str, str]]) -> ResultOut:
    meta = catalogue.checks.get(row.check_id)
    return ResultOut(
        id=row.id, check_id=row.check_id,
        title=meta.title if meta else row.check_id,
        category=meta.category if meta else "Unknown",
        status=row.status, severity=row.severity, severity_reason=row.severity_reason,
        accepted=row.status == "FAIL" and (row.check_id, row.resource_id) in accepted,
        region=row.region, resource_type=row.resource_type,
        resource_id=row.resource_id, message=row.message, evidence=row.evidence,
    )
