# CloudSentry — Phase 6: Dashboard and Report Generation

**Document status:** v1.0
**Code:** `cloudsentry-sme/src/`, `backend/cloudsentry/reports/`, `backend/cloudsentry/api/app.py`

## 1. Technical Approach

The original React interface displayed a hardcoded list of findings, simulated scan progress with a timer, requested AWS secret keys in a browser form and called a third-party AI API from the browser with an embedded key. It kept its visual design but was rebuilt on the real API, with these changes:

| Removed | Replaced by |
|---|---|
| Hardcoded `CHECKS` data and "Use Sample Data" | Results from the API. The interface contains no mock data. |
| Timer-based progress animation | Polling of the real scan status and progress every 1.5 s |
| Access key and secret key form | A selector listing local AWS profile *names* |
| Azure and GCP tabs marked "soon" | AWS only, matching the scope |
| Embedded Gemini key and AI Advisor tab | Removed. The feature did not work securely, so it is not presented. |

The browser communicates only with the Vite development server, which proxies `/api` to the backend on `127.0.0.1:8000`. AWS credentials therefore never reach the frontend.

## 2. Components

| File | Purpose |
|---|---|
| `src/api.js` | API client; converts failures into readable messages |
| `src/ConnectPage.jsx` | Backend status, profile and region selection, account verification, live scan progress, account list and results history |
| `src/Dashboard.jsx` | Overview, Findings, Compliance and Scan errors views; report actions; risk acceptance |
| `src/ui.jsx`, `src/theme.js` | Shared components and tokens |
| `backend/cloudsentry/reports/` | Jinja2 report template and generator |
| `backend/cloudsentry/summary.py` | Summary figures shared by the dashboard and report, so the two cannot disagree |

## 3. Dashboard Views

| View | Content | Requirement |
|---|---|---|
| Overview | Score gauge, open findings by severity, results by category, score trend across scans, priority findings, incomplete-scan and critical alerts | FR-14, FR-15 |
| Findings | Every resource-level result. Filters for status, severity and category; search across resource, region, check ID, title and framework control (for example `CIS 2.1.4`). Expanding a result shows evidence, rationale, remediation, mappings and risk acceptance. | FR-07, FR-13, FR-16, FR-18 |
| Compliance | Per-framework control status with the non-certification notice | FR-11, SR-10 |
| Scan errors | Failed API calls with cause, next step and the AWS error | FR-08 |

**Design notes.** Passed and accepted results are visually subdued so that open failures stand out. Severity is always shown as text as well as colour. A compliance percentage is labelled "of assessed controls passed" and shown with "Not assessed" counts, so it cannot be read as overall framework compliance.

## 4. Assessment Report

`POST /api/scans/{id}/reports` writes an HTML file under `<data dir>/reports/`, records its SHA-256 in the database and returns its ID. `GET /api/reports/{id}/download` returns the file, and `GET /api/scans/{id}/report` renders a preview.

| Section | Content |
|---|---|
| Header | Account, scan ID and status, times, duration, regions, identity used, engine and catalogue versions |
| 1. Executive summary | Score, open findings by severity, totals, incomplete-assessment notice, results by category |
| 2. Scope and methodology | Read-only method, checks, severity approach, score formula |
| 3. Findings | Severity, resource, message, severity adjustment, rationale, remediation, mappings, evidence |
| 4. Framework mapping coverage | Disclaimer and per-control status for all three frameworks |
| 5. Checks that could not be evaluated | Failed calls with cause, next step and AWS error |
| 6. Passed checks | Passed resources per check |
| 7. Limitations | What the assessment does not establish |

**PDF.** *Superseded on 2026-12-06: the backend now generates the PDF itself with ReportLab (`GET /api/scans/{id}/report.pdf`); see `11-technical-audit.md`. The original note follows.* The report has print styling, and the user creates a PDF with the browser's *Print → Save as PDF*. This is a deliberate simplification of FR-17, avoiding a heavy native PDF dependency on Windows. It was tested by rendering a generated report with headless Microsoft Edge, which produced an 11-page, 351 KB PDF. The PDF's page layout has not been visually reviewed and should be checked before submission.

## 5. Deviations from the Earlier Design

| Design item | Final state | Reason |
|---|---|---|
| Server-generated PDF (FR-17) | Browser print to PDF | See §4 |
| `report.file_path` column | `file_name` only | Reports are looked up by database ID and resolved inside the reports folder, which prevents path traversal |
| `format` includes PDF | HTML only | As above |
| Alembic migrations | Not adopted; tables are created at start-up | Single-user local tool in an academic prototype. A production release should add migrations. |
| AI explanations (in the original UI, not in the requirements) | Removed | See §1 |

## 6. Security Issues and Mitigations

| Threat | Mitigation | Evidence |
|---|---|---|
| Stored XSS through resource names, tags or error text | React escapes output and no raw HTML rendering is used; Jinja2 autoescaping; report Content-Security-Policy forbids scripts and remote loads | Automated test inserts a script tag and checks it is escaped; CSP header tested |
| Another website reading results by DNS rebinding | `TrustedHostMiddleware` accepts only `127.0.0.1` and `localhost` | Automated test (added during Phase 7 review) |
| Another website calling the API across origins | CORS allow-list | Automated test |
| Path traversal on download | Lookup by ID; resolved path must sit directly inside the reports folder | Implemented; unknown ID tested |
| Secrets in the browser bundle | No keys or credentials in frontend code; source and build artifacts scanned | Pattern scan (2026-11-04): none found |
| Reports exposing sensitive configuration | Reports stay on the local machine. Users should treat them as confidential. | User guide |

**Residual risk.** The API has no user authentication, relying on local-only binding. Any process on the same computer can call it. This is acceptable for a single-user tool but not for a shared host. Fonts are self-hosted (see the 2026-12 redesign note below), so neither front end makes an external request.

## 7. Testing (actual results)

| Test | Result |
|---|---|
| ESLint (`npx eslint .`) | No errors |
| Production build (`npm run build`) | Succeeds |
| Browser walkthrough against the emulator (2026-11-03/04): setup, scan progress, overview, findings detail with severity reason, compliance, scan errors, report | Worked as designed; no console errors |
| Phone-width layout (375 px) | No horizontal page overflow; tab bar scrolls within its container |
| Report reconciliation, hash, headers, escaping and refusal for unfinished scans | Automated tests pass |
| Real AWS | The dashboard displayed the first real scan (performed by the project owner). See `09-phase7-integration-and-testing.md` §3. |

**Not tested.** There are no automated frontend component tests; the UI was verified manually. No usability study has been run (see `10-final-evaluation.md` §5).

**Defect found during browser testing.** Windows PowerShell 5.1 corrupted non-ASCII characters in several files during scripted edits, displaying `Ã—` in place of `×`. All affected files were repaired and rechecked, and later edits avoided that method.

## 8. Visual Redesign and Landing Page (2026-11-04, verified 2026-11-25)

### 8.1 Dashboard redesign

The dashboard's presentation was refined after the functional build. Data flow, API calls and wording of results did not change.

| Change | Detail |
|---|---|
| Typography | Bricolage Grotesque and Martian Mono (OFL, self-hosted in `branding/fonts/`), with the type scale in `branding/tokens.css`. Originally IBM Plex from Google Fonts. |
| Motion | `src/motion.js`: GSAP for entrances, count-up numbers and the score gauge; Lenis for smooth scrolling. Animations only decorate values that are already final: the exact number is always written at the end, and with *reduced motion* turned on the UI shows final values immediately with native scrolling. |
| Components | Originally `SpotlightCard` and `ShinyText` from React Bits. Since the 2026-12 redesign they are no longer imported; the copies remain in `src/components/reactbits/` and can be deleted. |
| Interaction | Hover and focus states, expanding finding panels, `aria-expanded`, `aria-pressed` and `aria-current` on toggles and tabs |

**Third-party licences.** GSAP 3.15.1 and `@gsap/react` 2.1.2: GSAP Standard "no charge" licence. Lenis 1.3.27: MIT. React Bits components: MIT with Commons Clause (`src/components/reactbits/LICENSE.md`), which permits use within an application but not resale of the components themselves. All allow use in this project. The production JavaScript bundle grew from 229 kB to 382 kB (127 kB gzip).

**Verification on 2026-11-25**, against the emulator with all seed tiers:
- ESLint and build pass, and `npm audit` reports 0 vulnerabilities.
- No horizontal page overflow at 375, 768, 1024 and 1440 px on any tab. At 375 px the scan-errors table scrolls inside its own card.
- Opening an account, every tab, expanding findings, and accepting then revoking a risk all worked through the real UI.

**Defect found and fixed.** Finding rows set the `border` shorthand together with `borderLeft`. React warned about it and, after a row was opened and closed, dropped the severity colour from the row's left edge. Every side is now set separately. A repeat walkthrough in a fresh browser tab produced no console errors or warnings.

### 8.2 Landing page (`cloudsentry-demo.html`)

A standalone presentation page with local copies of GSAP and Lenis in `cloudsentry-demo-assets/`. As first written, it described CloudSentry as a commercial product and contained statements that were not true of this project. These were corrected on 2026-11-25:

| Was | Now |
|---|---|
| "Trusted by 120+ Malaysian SMEs"; three testimonials with names, job titles and companies | Removed. The project has no users yet. Replaced by an accurate "How it is tested" section. |
| RM 149/month pricing; trial; Azure; email alerts; CSV export; "AI Security Advisor, powered by Claude" | Replaced by a "Project Status" section listing what is implemented, being evaluated and out of scope |
| "CIS Certified" badge | "Framework mapping, not certification" |
| "Enter your AWS read-only access key and secret" | Choose a local AWS profile; the app never sees keys |
| "20+ checks … in under 5 minutes"; "5 min to first report" | 30 checks; no speed claim, as real scan time has not been measured |
| ISO 27001:2013 (`A.9.4`), NIST CSF 1.1 (`PR.AC-7`) and CIS `4.x` IDs | The IDs CloudSentry actually maps: ISO/IEC 27001:2022, NIST CSF 2.0, CIS v3.0.0 `5.x` |
| Uncited "80%" and "17%" statistics | Removed. The figures that remain name their source and year (Gartner 2019, Verizon DBIR 2019, IBM 2018). |
| "Book My Demo" form that collected name and email and showed "You're booked!" without sending anything | Replaced by setup instructions; the page collects no data |
| Sample dashboard and compliance bars with no label | Labelled "Illustrative example, not real scan data" |

The three quoted statistics are cited from memory of the original publications and should be checked against those sources before the page is shown to examiners.

## 9. Verification Against Objectives

| Objective | Contribution |
|---|---|
| O1 Detection | Real findings are shown with their evidence and the rule that produced them |
| O2 Compliance | Control-level coverage with an explicit distinction from certification |
| O3 SME usability | A guided setup, no credential entry, plain-language remediation and a shareable report. Actual usability has not yet been measured. |

## Redesign note (December 2026)

Both front ends were reskinned to one visual system, "Survey Instrument", defined in `branding/tokens.css`. Logic, API calls and routes are unchanged.

- Severity is always shown as glyph + word + colour (◆ Critical, ▲ High, ■ Medium, ● Low). ERROR results use a hatched ⊘ style, so they never look like PASS or a severity.
- The dashboard uses real ARIA tabs (arrow keys, Home, End) and buttons instead of clickable divs. It has explicit loading, empty and error states. UI motion stays under 300 ms and is skipped with reduced motion.
- Measured text contrast meets WCAG 2.1 AA on every dashboard tab.

