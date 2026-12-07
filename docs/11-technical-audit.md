# CloudSentry — Technical Audit Report

**Date:** 2026-12-06  **Scope:** the whole repository, checked against *FYP REPORT - AHMAD DANIAL.docx* (the primary source of requirements).
**Method:** the code was audited first and changed second. Every figure below comes from a command that was run on 2026-12-06. Where something was not run, this report says so.

---

## A. Project Completion Assessment

**Counting method.** The FYP report makes 17 deliverable commitments: 11 functional features (6 scanning modules, compliance, risk classification, remediation, dashboard, PDF report) and 6 other commitments (Gemini AI recommendations, Docker deployment, API-key authentication, PostgreSQL, real-AWS accuracy evaluation, user acceptance testing). Each one is graded on the evidence below.

| Measure | Result |
|---|---|
| Core functional features complete (verified with moto and the browser) | **11 of 11 (100%)** |
| All 17 report commitments complete as written | **11 of 17 (65%)**: 2 replaced by an equivalent (SQLite for PostgreSQL; local-only access control for API keys), 4 not done (Gemini, Docker, real-AWS evaluation, UAT) |
| **Final assessment** | **PARTIALLY COMPLETE.** The software is functionally complete for the six services. The evaluation evidence the report promises (real-AWS accuracy and usability) has not been produced, and the report text describes features (Gemini, Docker, Flask/PostgreSQL, X-API-Key) that the code does not have. |

---

## B. Feature Audit

| Feature | Status | Evidence | Notes |
|---|---|---|---|
| IAM scanning | COMPLETE | 11 checks (CS-IAM-001…011); unit tests; Scenario A detects CS-IAM-006 | CS-IAM-003 (root access keys) is N/A under moto, because moto's credential report has no root row |
| S3 scanning | COMPLETE | 6 checks; Scenario A detects CS-S3-001/002/003 | — |
| EC2 scanning | COMPLETE | 9 checks (security groups, NACLs, default SG, IMDSv2, flow logs, EBS default encryption); Scenarios A and B | — |
| CloudTrail scanning | COMPLETE | 3 checks; **CS-LOG-004 (KMS encryption of trail logs, CIS 3.5) added in this audit** | — |
| RDS scanning | COMPLETE | 2 checks (public access, storage encryption); Scenario C has a private encrypted instance that passes | — |
| KMS scanning | COMPLETE (moto only) | **Was MISSING. Added:** collector `collectors/kms.py`, check CS-KMS-001 (rotation of customer managed keys, CIS 3.6); Scenario B detects it | Not verified on real AWS (a KMS key costs money and has a 7-day minimum deletion wait, so it is in the ground truth as a manual case) |
| Compliance mapping | COMPLETE | CIS v3.0.0, NIST CSF 2.0, ISO/IEC 27001:2022; per-control status; **score % now computed by the backend** (`compliance_percent`) and shown in the dashboard, HTML and PDF | Mappings are indicators, not certification. Every report says so. |
| Risk classification | COMPLETE | Each finding has title, description, resource, severity (Critical/High/Medium/Low), controls and remediation; context rules R1–R3 (e.g. Scenario A escalates CS-S3-002 to Critical) | — |
| Remediation guidance | COMPLETE | Console steps for 32/32 checks, CLI templates for 27/32; advisory only | CLI commands have not been run against real AWS |
| Dashboard | COMPLETE | Browser E2E: connect → scan → overview (posture 80, 2 Critical / 4 High) → findings filters → compliance tab; no console errors | — |
| PDF report | COMPLETE | **Was PARTIAL** (browser print only). Added server-side ReportLab PDF `GET /api/scans/{id}/report.pdf` with executive summary, severity classification, compliance score breakdown with failed-control explanations, findings summary, grouped remediation, scope and limitations; checked visually (5 pages). Sample: [results/sample-report-scenario-a-moto.pdf](results/sample-report-scenario-a-moto.pdf) | The AWS account ID is redacted |
| Gemini AI recommendations | MISSING — *needs clarification* | No AI code in the repository. It was removed earlier because the original prototype had a hard-coded API key. Remediation is deterministic and comes from the catalogue. | Not added in this audit (instruction: no unnecessary AI). Either update the report to list it as future work, or re-add it later with server-side key handling and grounding in findings only. |
| Docker / Compose | MISSING | No Dockerfile or compose file. The Docker daemon was not running, so nothing could be verified. | Update the report, or add a container later |
| API authentication (X-API-Key) | Replaced by equivalent | Local-only design: binds to 127.0.0.1, TrustedHost (stops DNS rebinding), strict CORS, JSON-only bodies. Tested: a cross-site `text/plain` POST gets 422 and creates no scan; a foreign-origin preflight gets no allow-origin header | The report should describe this design, not API keys |
| Database | Replaced by equivalent | SQLite via SQLAlchemy 2 (report says PostgreSQL) | Correct for a single-user local tool; update the report |
| Web framework | Different | FastAPI + Pydantic (report says Flask + marshmallow) | Update the report |
| Real-AWS accuracy evaluation | MISSING | Procedure ready (`09` §5, `scripts/sandbox/`), not run | Owner task |
| Usability evaluation / UAT | MISSING | Not run | Owner task. The report's UAT figures have no evidence behind them. |

---

## C. Unnecessary Features

Nothing in the core was removed. Removal rules followed: the six scanners, compliance, severity, remediation, PDF and the security controls were kept, and dependencies were checked before each deletion.

| Item | Location | Reason | Removed? | Impact |
|---|---|---|---|---|
| Unused reactbits components (ShinyText, SpotlightCard and their LICENSE) | `cloudsentry-sme/src/components/` | Zero imports | **Yes** (a copy exists in `.backup-2026-12-05/`) | None; lint and build pass |
| Unused Vite template assets | `cloudsentry-sme/src/assets/` (hero.png, react.svg, vite.svg), `public/icons.svg` | Zero references | **Yes** | None |
| Unused `C` colour export | `cloudsentry-sme/src/theme.js` | Zero imports | **Yes** | None |
| Client-side compliance % calculation | `Dashboard.jsx` | Duplicated logic; now comes from the backend | **Yes** (replaced) | One source of truth for dashboard, HTML and PDF |
| `createReport` / `reportDownloadUrl` client calls | `src/api.js` | UI now downloads the PDF | **Yes** | HTML archive endpoints are still in the API |
| Backup copy of the project | `.backup-2026-12-05/` | Duplicate | No — *safe to remove* after you confirm you don't need it | None at runtime |
| Marketing landing page | `cloudsentry-demo.html`, `cloudsentry-demo-assets/`, `site/`, `branding/preview.html`, `scripts/build-demo-site.sh`, `docs/awwwards-submission.md`, `docs/results/lighthouse/` | Not an FYP requirement | No — *needs clarification* (it may be used in the presentation) | None at runtime |
| `skills-inventory.md` (356 KB) | repository root | Unrelated to CloudSentry | No — *safe to remove*; leave it out of the source submission | None |
| Empty root `package-lock.json` | repository root | Not used | No — *safe to remove* | None |
| HTML report archive (`POST/GET /api/scans/{id}/reports`, `report` table) | `api/app.py`, `db/models.py` | Not used by the UI any more | No — *must be retained* for now (existing DBs, tests) | — |
| GSAP / Lenis animation | frontend | Decorative | No — *must be retained* (working, used by the UI) | — |

---

## D. Missing Functionality and Fixes

| Gap | Fix in this audit |
|---|---|
| KMS module missing (one of the six services in the report) | Added a collector and CS-KMS-001, plus mappings, Prowler mapping and ground truth |
| CloudTrail did not check log encryption | Added CS-LOG-004 |
| No real PDF (browser print only) | Added a ReportLab PDF endpoint and a **Download PDF report** button |
| Compliance % existed only in the frontend, and the report had no score breakdown | `compliance_percent()` in the backend; shown in the dashboard, HTML and PDF together with its formula |
| No end-to-end scenario tests (A/B/C) | `tests/integration/test_scenarios.py` |
| Not fixed (outside scope or needs the owner) | Gemini, Docker, real-AWS evaluation, UAT; see G |

---

## E. Code Changes

**New files:** `backend/cloudsentry/collectors/kms.py`, `backend/cloudsentry/checks/kms.py`, `backend/cloudsentry/reports/pdf.py`, `backend/tests/integration/test_scenarios.py`, `backend/tests/unit/test_kms_and_scores.py`, `backend/tests/api/test_pdf_report.py`, this document, `docs/results/sample-report-scenario-a-moto.pdf`.

**Modified:** `catalogue/checks.yaml` (v0.3.0, 32 checks), `catalogue/__init__.py` (Encryption category), `checks/__init__.py`, `checks/audit_logging.py` (CS-LOG-004), `collectors/__init__.py`, `collectors/cloudtrail.py` (KmsKeyId), `compliance.py` (score), `api/app.py` (PDF endpoint), `reports/templates/report.html` (score, KMS scope), `evaluation/prowler.py`, `scripts/sandbox/ground_truth.yaml`, `backend/pyproject.toml`, `cloudsentry-sme/src/{Dashboard.jsx, api.js, theme.js, ConnectPage.jsx}`, `cloudsentry-demo-assets/catalogue.js` (regenerated), `README.md`, `docs/{README, 02, 08, 10, user-guide}.md`, `cloudsentry-sme/README.md`.

**Removed:** `cloudsentry-sme/src/components/`, `cloudsentry-sme/src/assets/`, `cloudsentry-sme/public/icons.svg`.

**Dependencies:** added `reportlab>=4.2,<5.0` (runtime, needed for the PDF; pure Python, no native build); dev dependencies `pytest-cov` and the `kms`/`cloudtrail` moto extras. In the dev venv only, `filelock` was upgraded 4.2.7 → 4.3.x (it is not a CloudSentry dependency, but pip-audit reported 30 CVEs in it).

**Bugs fixed:** the compliance score was calculated differently in different places (now one backend function); the PDF escapes untrusted resource names (ReportLab markup injection was tested).

---

## F. Testing Results

All tests ran on 2026-12-06 on Windows 11 with Python 3.13.13.

| Suite | Tests | Result |
|---|---|---|
| Unit (checks, engine, compliance, risk, evaluation, KMS and scores) | 189 | passed |
| API (endpoints, reports, risk acceptance, PDF and security) | 49 | passed |
| Integration (moto full scan + Scenarios A/B/C) | 9 | passed |
| **Total** | **247** | **247 passed, 0 failed** (109.6 s) |
| *Added 2026-12-07:* multi-account test (4 emulated accounts, one installation) | 20 | passed; full suite now **267 passed**. See [12-multi-account-user-testing.md](12-multi-account-user-testing.md) |
| Statement coverage (`pytest --cov=cloudsentry`) | 2220 statements | **89%** (`__main__` entry points 0%; PDF module 91%) |
| Frontend `eslint` / `vite build` | — | clean / built (367.6 kB JS) |
| `npm audit --omit=dev` | — | 0 vulnerabilities |
| `pip-audit` | — | 0 after the filelock upgrade |
| `bandit -r cloudsentry` | — | 0 High, 0 Medium, 4 Low. All 4 are false positives: three B105 on status strings `"PASS"`, `"True"`, `"1"`, and one B406 on `xml.sax.saxutils.escape`, which is used to *escape output*, not to parse XML |

**Scenario tests** (moto, us-east-1, run through the real API):

| Scenario | PASS / FAIL / ERROR / N/A | Posture | CIS / NIST / ISO | Failed checks |
|---|---|---|---|---|
| A — public S3, user without MFA, SSH open, CloudTrail off | 35 / 6 / 0 / 5 | 79.8 | 81.0% / 45.5% / 50.0% | CS-S3-002 Critical, CS-S3-003 Critical, CS-S3-001 High, CS-IAM-006 High, CS-NET-001 High, CS-LOG-001 High |
| B — CloudTrail on, MFA on, S3 blocked; open network rules and KMS rotation off | 35 / 3 / 0 / 3 | 92.9 | 87.0% / 72.7% / 78.6% | CS-NET-001 High, CS-NET-002 High, CS-KMS-001 Medium |
| C — all secure | 38 / 0 / 0 / 3 | 100.0 | 100% / 100% / 100% | none |

The tests assert the *exact* set of failed checks and their severities. Each scenario's PDF downloaded with HTTP 200 (A 15.3 KB, B 11.5 KB, C 7.3 KB).

**Browser E2E** (moto backend and Vite dev server): connect account, scan, dashboard, findings filter (including the new Encryption area), compliance tab, PDF download through the proxy (200, `application/pdf`), HTML report. No console errors; the backend logged only 200 responses.

**Not tested:** real AWS (apart from the earlier IAM and S3 listing), LocalStack (moto was used instead), Docker, performance on a large account, usability with real users.

**Outstanding defects:** none known in the code. A known limitation: moto cannot model root MFA or a root credential-report row, so CS-IAM-002 and CS-IAM-003 are covered by unit tests rather than scenarios.

**Security review summary:** read-only `before-call` guard (only Describe/Get/List and GenerateCredentialReport are allowed); no credentials are stored (AWS profile name only); API bound to 127.0.0.1 with TrustedHost and strict CORS; Pydantic `extra="forbid"` validation; SQLAlchemy ORM only, with no raw SQL built from input; React escaping with no `dangerouslySetInnerHTML`; HTML report autoescaped with a script-blocking CSP; PDF escaped, with the account ID redacted and `nosniff` / `no-store` headers; no remediation is ever executed; no AI, so no prompt-injection surface.

---

## G. Final FYP Readiness

| Purpose | Ready? | Condition |
|---|---|---|
| Supervisor demo | **Yes** | Use a sandbox AWS account, or demo mode (`python -m cloudsentry --demo`, added 2026-12-08): four simulated accounts, no AWS needed, reports marked DEMO DATA |
| Technical evaluation | **Partly** | The code and tests are ready; real-AWS accuracy figures are missing |
| Presentation | **Yes**, if the slides use the measured figures above | — |
| Source code submission | **Yes**, once the items marked *safe to remove* in C are cleaned out | — |

**Remaining tasks, by priority:**

1. **Correct the FYP report.** Replace figures that have no evidence behind them (for example the claimed 99 tests, 31/44/38% scores, 42 checks and the 5-user UAT) with the measured results in F, and update the technology stack (FastAPI, SQLite, React 19, ReportLab, local-only access control in place of API keys).
2. **Decide on Gemini and Docker.** Either list them as future work in the report, or implement them. Gemini would need server-side key storage and output grounded only in findings.
3. **Run the real-AWS accuracy evaluation** (`docs/09` §5), including KMS rotation on one paid key, and fill in `10-final-evaluation.md` §4.
4. **Run the usability study** (`10` §5) after checking your institution's ethics rules.
5. Remove the backup folder, `skills-inventory.md` and the empty `package-lock.json` from the submission copy, and decide whether the marketing landing page stays.
