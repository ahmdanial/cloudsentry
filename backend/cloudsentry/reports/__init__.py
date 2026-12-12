"""Assessment report generation (HTML, print-ready for PDF via the browser).

Security: the Jinja2 environment autoescapes everything because resource names,
tags and messages originate from the scanned account and are untrusted (SR-08).
The report carries a Content-Security-Policy that forbids scripts and remote loads.
"""

from __future__ import annotations

import hashlib
import json
from datetime import datetime, timezone
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape
from sqlalchemy.orm import Session

from cloudsentry import __version__
from cloudsentry.catalogue import SEVERITIES, Catalogue
from cloudsentry.comparison import compare_scans
from cloudsentry.compliance import framework_coverage
from cloudsentry.db.models import Report, Scan, ScanErrorRecord
from cloudsentry.scoring import SEVERITY_WEIGHTS
from cloudsentry.summary import accepted_keys, build_summary, classify_scan_error, scan_results

_env = Environment(
    loader=PackageLoader("cloudsentry.reports", "templates"),
    autoescape=select_autoescape(default=True, default_for_string=True),
    trim_blocks=True,
    lstrip_blocks=True,
)
_env.filters["pretty_json"] = lambda value: json.dumps(value, indent=2, sort_keys=True, default=str)


DEMO_NOTICE = ("DEMO DATA: this report was produced in CloudSentry demo mode from a simulated AWS "
               "account. It does not describe any real AWS account.")


def build_context(db: Session, scan: Scan, catalogue: Catalogue, demo: bool = False) -> dict:
    rows = scan_results(db, scan.id)
    accepted = accepted_keys(db, scan.account_id)
    order = {s: i for i, s in enumerate(SEVERITIES)}

    findings = []
    for r in rows:
        if r.status != "FAIL":
            continue
        meta = catalogue.checks[r.check_id]
        findings.append({"row": r, "meta": meta, "severity": r.severity or meta.severity,
                         "accepted": (r.check_id, r.resource_id) in accepted})
    findings.sort(key=lambda f: (f["accepted"], order[f["severity"]], f["meta"].id, f["row"].resource_id))

    passed_by_check: dict[str, int] = {}
    for r in rows:
        if r.status == "PASS":
            passed_by_check[r.check_id] = passed_by_check.get(r.check_id, 0) + 1

    return {
        "scan": scan,
        "account": scan.account,
        "generated_at": datetime.now(timezone.utc),
        "engine_version": __version__,
        "summary": build_summary(scan, rows, catalogue, accepted),
        "findings": findings,
        "errors": [
            {"api_call": e.api_call, "region": e.region, "error_code": e.error_code, "message": e.message,
             **classify_scan_error(e.error_code, e.message)}
            for e in db.query(ScanErrorRecord).filter(ScanErrorRecord.scan_id == scan.id).all()
        ],
        "error_results": [r for r in rows if r.status == "ERROR"],
        "compliance": framework_coverage(catalogue, ((r.check_id, r.status) for r in rows)),
        "catalogue": catalogue,
        "passed_by_check": passed_by_check,
        "severities": SEVERITIES,
        "weights": SEVERITY_WEIGHTS,
        "demo": demo,
        "demo_notice": DEMO_NOTICE if demo else None,
        "comparison": compare_scans(db, scan, catalogue),
    }


def render_html(context: dict) -> str:
    return _env.get_template("report.html").render(**context)


def generate_report(db: Session, scan: Scan, catalogue: Catalogue, reports_dir: Path,
                    demo: bool = False) -> Report:
    html = render_html(build_context(db, scan, catalogue, demo)).encode("utf-8")
    reports_dir.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    file_name = f"cloudsentry-scan-{scan.id}-{stamp}.html"
    (reports_dir / file_name).write_bytes(html)
    report = Report(scan_id=scan.id, format="html", file_name=file_name, sha256=hashlib.sha256(html).hexdigest())
    db.add(report)
    db.commit()
    return report
