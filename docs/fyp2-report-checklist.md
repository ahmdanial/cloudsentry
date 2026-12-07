# FYP2 Final Report — Revision Checklist

**Compared:** *FYP REPORT - AHMAD DANIAL.docx* (FYP1 version) against the CloudSentry code and `docs/` on 2026-12-07.
**How to use:** work top to bottom. Each item says what to **REMOVE**, **CHANGE** or **ADD**, with the source in this project to take the correct information from.

> **Read this first: the biggest risk in the current report.** Chapter 4 (§Unit Testing, §Integration Testing, §End-to-End Simulation, §UAT, §Procedure Result) reports results that were never measured: 99 unit tests with 88% coverage, scenario scores of 31/44/38% and 72/78/75%, "UAT with five SME participants", "Sprint 1/2/3: 100% Pass", and a 12-second scan. None of these match the code, and no UAT has been run. An examiner who runs the code will find this. Every one of these figures must be replaced with the **measured** results listed below, or removed. An honest "not yet done" is defensible; an unsupported number is not.

---

## 0. Before you start writing

- [ ] Check your faculty's FYP2 template. Most FYP2 reports add an **Implementation** and a **Testing & Results** chapter, so the structure becomes: 1 Introduction · 2 Literature Review · 3 Methodology · 4 System Design · **5 Implementation** · **6 Testing, Results & Discussion** · 7 Conclusion. The current Chapter 5 (Conclusion) moves to the end.
- [ ] Change every future-tense "will be developed / will use" sentence about the system into past tense ("was implemented", "uses"). FYP1 described a plan; FYP2 describes what was built.
- [ ] Rerun the test suite just before submission and use that day's numbers:
  ```powershell
  cd C:\Users\ahmad\Documents\Project\FYP\backend
  ```
  ```powershell
  .venv\Scripts\python.exe -m pytest -q --cov=cloudsentry
  ```
  Last measured: **267 passed, 0 failed (2026-12-07); 89% statement coverage (2026-12-06).**
- [ ] Decide now whether you will run the **real-AWS accuracy evaluation** and the **usability study** before submission (see §9). Chapters 6 and 7 depend on this decision.

---

## 1. Front matter

- [ ] **ABSTRACT** is empty. Write it last (150–300 words): problem, what CloudSentry is (read-only AWS assessment tool, 32 checks, 6 services, 3 frameworks), how it was built (FastAPI, React, SQLite), how it was tested (267 automated tests, moto scenarios, multi-account test, partial real-AWS scan), the key results, and the main limitation.
- [ ] **Declaration, Approval, Acknowledgment** pages are empty headings. Fill them in.
- [ ] **ADD** a Table of Contents, List of Figures and List of Tables (generate from Word headings and captions).
- [ ] **List of Abbreviations — REMOVE** terms you no longer use: OPA, IaC (unless kept in SWOT/future work), CIEM.
- [ ] **List of Abbreviations — ADD:** ARN, AWS, CLI, CORS, CSP (Content Security Policy — note the clash with "Cloud Service Provider" in Ch2), EBS, EC2, IMDS, KMS, MFA, NACL, ORM, PDF, RDS, REST, S3, SCP, SDK, STS, SUS, UAT, UI, VPC, FP/FN/TP/TN.

---

## 2. Chapter 1 — Introduction

**Typos and headings**
- [ ] "INRODUCTION" → **INTRODUCTION**; "Project Backgound" → **Project Background**; "Gant Chart" → **Gantt Chart**; Scope item 1: "outoutbound" → fix the whole sentence ("Disabling and monitoring in excess and misconfigured (e.g., permitting too much are common causes…" is broken).

**Background statistics**
- [ ] The Gartner claim "99% of cloud failures will be human error by **2025**" is now a past prediction. Rephrase in past tense or replace with a current source.
- [ ] Verify every statistic against the original source (SentinelOne 31%/95%, Exabeam 23%/82%). Cite each one in-text with author/year.

**Problem statement** — fine as is; light proofreading only.

**Objectives — CHANGE to match what was built**
- [ ] Objective 1 says "cloud environments (e.g. AWS, **Azure**, etc.)" and "**Continuous monitoring**". The tool is **AWS only** and scans are **started manually** (no scheduling). Reword: *"…automatically detect security misconfigurations in an AWS account through on-demand, read-only scans of IAM, S3, EC2/VPC, CloudTrail, RDS and KMS."*
- [ ] Objective 2 says it generates "a score that indicates the **full level of compliance**". The implementation deliberately does *not* do this: it reports the **percentage of assessed controls passed** and states that mappings are technical indicators, not certification. Reword accordingly.
- [ ] Objective 3 — keep, but add "dashboard" alongside reports.
- [ ] Chapter 4's conclusion says "each of the **four** objectives". There are **three**. Keep the count consistent everywhere.

**Scope — CHANGE**
- [ ] Item 1: remove "secret management" (no secrets check was built) and "outbound ports" (only inbound rules are checked). List the actual coverage: IAM, S3, EC2 security groups / NACLs / default SG / IMDSv2 / VPC flow logs / EBS default encryption, CloudTrail, RDS, KMS.
- [ ] Item 2: name exact versions: **CIS AWS Foundations Benchmark v3.0.0, NIST CSF 2.0, ISO/IEC 27001:2022 Annex A**.
- [ ] Item 3: trend over time **was implemented** — change "may enable" to "provides".
- [ ] Item 4: replace "continuous posture assessments" with "repeatable on-demand assessments with a score trend".
- [ ] **ADD an "Out of scope" list** (from `docs/01-requirements-analysis.md` §7): Azure/GCP, workload/OS vulnerability scanning, runtime threat detection, automated remediation, multi-user SaaS hosting, AWS Organizations-wide scanning, formal certification.

**Project benefit** — mostly fine. Change "SMBs" to "SMEs" consistently; remove "a large team of scientists".

**Gantt chart (Image #1)**
- [ ] Replace with the **actual** FYP2 timeline (Phases 1–8 as done: requirements → check catalogue → architecture → scanning engine → detection & compliance → risk & remediation → dashboard & reports → integration & testing → evaluation).

---

## 3. Chapter 2 — Literature Review

- [ ] §2.1 Introduction repeats §1.5 Project Benefit almost word for word. **REWRITE** it as an introduction to the review (what the chapter covers and why).
- [ ] §2.2: the 80%/99% statistic is attributed to UpGuard here but to Gartner in Ch1. Use one correct attribution.
- [ ] §2.3: "a scoping study published in **2011**" — Awan et al. is **2025**. Fix.
- [ ] §2.3: add 1–2 academic papers on rule-based misconfiguration detection / CSPM so the review isn't only industry blogs.
- [ ] §2.4 Existing Systems: **ADD AWS Security Hub (CSPM)** and **ScoutSuite** (both in `docs/01-requirements-analysis.md` §9). Security Hub is the most direct comparison for an AWS-only tool.
- [ ] §2.4: **ADD a comparison table**: Prowler / Security Hub / Prisma / Orca / Wiz / CloudSentry × (cost, AWS coverage, GUI, framework mapping, SME-oriented explanations, read-only, self-hosted, explicit ERROR vs PASS).
- [ ] §2.5 NIST CSF: says "**5** functions" (identify…recover). CSF **2.0 has 6** — add **Govern**. (Ch4 already mentions Govern, so the two chapters currently contradict each other.)
- [ ] §2.5: mark "NIST Cybersecurity Framework", "ISO/IEC 27001", "CIS Benchmarks" as proper sub-headings (Heading 3).
- [ ] §2.5 CIS: state that CloudSentry uses **v3.0.0** and note that AWS now recommends v5.0.0 (future work).
- [ ] §2.6 SWOT — update:
  - Weaknesses: add "32 checks only (Prowler has hundreds)", "no reachability analysis", "single user, local only".
  - Opportunities: "integration with Prowler" → Prowler is now used as the **comparison baseline** in the evaluation; say so.
- [ ] §2.7: "CSSM (Cloud Security Software)" → **CSPM**. The paragraph repeats the same sentence twice ("SMEs, on the other hand, face distinct challenges…"). Remove the duplicate.
- [ ] §2.7: "configuration drift, an issue affecting over 90% of cloud deployments" has no citation. Cite or remove.

---

## 4. Chapter 3 — Methodology

**Methodology description**
- [ ] §3.2.1: "refined iteratively based on feedback from S.M.E." — no SME feedback was collected. Remove, or replace with "supervisor feedback".
- [ ] §3.2.3: "FYP Phase 1 produces no executable software" — fine for FYP1, but now **ADD** what FYP2 actually delivered.
- [ ] "These correspond directly to the Gantt chart phases **17**" → "phases **1–7**".
- [ ] "FYP 1 Deliverable: … database schema, UI wireframes, Compliance Rule Matrix" — the FYP1 report contains **none** of these. Either remove the claim or point to where they now appear (FYP2 Ch4).
- [ ] Two tables are both numbered **Table 3.2**. Renumber all tables and figures.

**Sprint plans (§3.2.5) — CHANGE to what actually happened**
- [ ] Sprint 1 title "Scanning Engine & **AI Advisor**" and "Integrate the **Google Gemini API**" — **REMOVE**. No AI code exists; the Gemini call was removed because the prototype had a hard-coded API key. Remediation is deterministic, from the check catalogue. Move Gemini to **Future Work**.
- [ ] "detects the **seven** highest-priority misconfigurations" and "All **42** planned checks" — contradict each other and the code. Actual: **38 checks catalogued, 32 implemented** (6 deferred: CS-IAM-012/013/014, CS-S3-006/008, CS-LOG-003).
- [ ] Environment: remove **Docker, LocalStack, Git/GitHub**. Testing used **moto**; the project folder is **not a git repository**.
- [ ] Sprint 2: remove **Flask, PostgreSQL, Chart.js, AI Advisor chatbot, "user can log in"** (there is no login; the tool is single-user, local-only).
- [ ] Sprint 3: remove "Package into a **Docker Compose** bundle" and "one-command deployment" (no Dockerfile exists). Remove "**UAT with five SME users**" unless you actually run it.
- [ ] Recommended: describe the work as the **8 implementation phases** actually followed (`docs/01`–`docs/10`) rather than three idealised sprints, or map the phases onto sprints honestly.

**Scrum artefacts table**
- [ ] "Maintained as a **GitHub Issues board**", "committed to the **main branch**" — only keep what you really did. If you used none of these, replace with what you used (phase documents in `docs/`, written verification sections per phase, supervisor meetings).

**Findings from data collection (§3.3)**
- [ ] §3.3.1.1: "applications using an **Internet of Things** (IoT)" — wrong topic; remove. The paragraph about CSA "zero-day exploits" is garbled; rewrite.
- [ ] §3.3.1.1: "from 78 days to less than 48 hours" contradicts "180 days" in the same paragraph. Check the source.
- [ ] §3.3.1.4: "**Oracle** Security" → **Orca** Security.
- [ ] §3.4 / §3.4.6: "secondary literature and **primary interview data**" and "the **survey** where **87.5%** of participants…" — the report contains **no** survey or interview section. **Decided 2026-12-07: no survey or interviews were done → REMOVE every reference to primary data** (the Ch3 "primary interview data" and 87.5% sentences, and "literature and primary data analysis" in the Ch4 outcomes section). Also remove Braun & Clarke (2006) from References if no thematic analysis was done.
- [ ] **Table 3.3 — CHANGE**: map each category to the real check IDs and severities; mark **"Weak secrets management" as not implemented**; "MFA not enforced" → CS-IAM-002, CS-IAM-006; "Disabled logging" → CS-LOG-001, CS-NET-008; "Unencrypted data at rest" → CS-EBS-001, CS-RDS-002, CS-LOG-004, CS-KMS-001.

**Development tools (§3.4) — REWRITE the whole section and Table 3.4**

| Component | FYP1 report says | Actually used (source: `backend/pyproject.toml`, `cloudsentry-sme/package.json`) |
|---|---|---|
| Language | Python 3.11 | Python ≥3.11 (developed and tested on **3.13.13**) |
| Web framework | Flask 3.x, Flask-RESTful, Flask-CORS, marshmallow | **FastAPI + Uvicorn + Pydantic v2** |
| Frontend | React 18, Tailwind, Chart.js, Axios | **React 19 + Vite 8**, native `fetch`, custom CSS design tokens (`branding/tokens.css`), GSAP/Lenis for motion |
| Database | PostgreSQL 15 + SQLAlchemy | **SQLite + SQLAlchemy 2** (single-user local tool; ORM keeps a PostgreSQL path open) |
| Rule definitions | JSON files | **YAML** catalogue: `checks.yaml`, `frameworks.yaml` (PyYAML) |
| Reports | ReportLab | **ReportLab 4** (PDF) + **Jinja2** (HTML report) |
| AWS emulation | LocalStack | **moto 5** (unit/integration), AWS CLI + bash seed/teardown scripts (sandbox) |
| Containers | Docker + Compose | **None** — remove |
| AI | Gemini 2.0 Flash | **None** — remove (future work) |
| Testing | pytest + moto | pytest, pytest-cov, httpx (FastAPI TestClient), moto |
| Security tooling | — | **bandit, pip-audit, npm audit, ESLint** — add |
| Comparison | — | **Prowler** (baseline for evaluation) — add |
| Version control | Git/GitHub, Gitflow | Not a git repo — remove or state the truth |

- [ ] Replace the logo images (#7–#13) to match: remove Flask, PostgreSQL, Docker, Gemini logos; add FastAPI, SQLite, Vite, moto.
- [ ] Each tool paragraph should give the **reason** for the choice (e.g. SQLite: no server for a single-user SME install; FastAPI: built-in validation with Pydantic and auto-generated API docs).

---

## 5. Chapter 4 — System Design

**Introduction & architecture**
- [ ] §4.1 and Table 4.1: replace Flask/PostgreSQL/Docker/Tailwind/Chart.js with the real stack. Remove the "Infrastructure: Docker" row.
- [ ] Severity list says "(low, medium, high)" — there are **four** levels: Critical, High, Medium, Low.
- [ ] §4.2.2 Presentation Layer says the dashboard is built with **Flask + Jinja2 templates**. Wrong — it is a **React + Vite** single-page app calling the REST API. Rewrite.
- [ ] **REPLACE Figure 4.2.1** with the real architecture: React UI (localhost:5173) → FastAPI (127.0.0.1:8000) → orchestrator → collectors → configuration snapshot → rule engine (checks as pure functions) → compliance mapper → risk scorer → SQLite / report generator; AWS profile in `~/.aws`. A Mermaid version is in `docs/03-architecture-and-database.md` §2 — **but remove the "AWS Config" and "Access Analyzer" collectors from it, which were not built.**
- [ ] **ADD the key design decision**: collection is separated from evaluation. Collectors call AWS once and build a snapshot; checks never call AWS. This is why every rule can be unit-tested without AWS (`docs/03` §1).
- [ ] **ADD** a scan sequence diagram (`docs/03` §2, "Scan sequence").
- [ ] §4.2.4 Integration Layer: remove "**AWS Config**" from the list of services queried. Add **RDS and KMS**. Replace "IAM credentials or STS temporary credentials" with "a **named local AWS profile** (preferably SSO), using AWS managed policies **SecurityAudit + ViewOnlyAccess**".
- [ ] §4.2.5 Data Layer: PostgreSQL → **SQLite**; "JSON files" → **YAML catalogue**.
- [ ] §4.2.6 Data-flow Step 1: "provides pre-configured AWS credentials" → "selects a local AWS **profile name**; the application never sees access keys".

**ADD these design sections (all currently missing)**
- [ ] **Database design**: ERD + table descriptions. Implemented tables (`backend/cloudsentry/db/models.py`): `aws_account`, `scan`, `check_result`, `scan_error`, `risk_acceptance`, `report`. Note that check definitions and control mappings are loaded from the YAML catalogue, not stored as tables (a change from the `docs/03` design). Note: no Alembic migrations; tables are created at start-up.
- [ ] **REST API table** (`backend/cloudsentry/api/app.py`): `/api/health`, `/api/profiles`, `/api/regions`, `/api/checks`, `/api/accounts` (GET/POST/DELETE), `/api/scans` (GET/POST), `/api/scans/{id}`, `…/results`, `…/errors`, `…/summary`, `…/compliance`, `…/report` (HTML), `…/report.pdf`, `…/reports`, `/api/reports/{id}/download`, `/api/risk-acceptances` (GET/POST/DELETE).
- [ ] **Check catalogue**: a table of all **32 implemented checks** (ID, title, service, severity, CIS / NIST / ISO mapping), from `docs/02-check-catalogue.md`. Put the full table in an appendix if it is long; give a summary by area in the chapter (IAM 11, S3 6, EC2/VPC/EBS 9, CloudTrail 3, RDS 2, KMS 1 = 32; counted from `checks.yaml`).
- [ ] **Result states**: PASS / FAIL / **ERROR** / NOT_APPLICABLE, and the rule that **an error is never reported as PASS** (FR-08). This is one of CloudSentry's main differentiators — explain why.
- [ ] **Severity rubric** (exposure, impact, exploitability → Critical/High/Medium/Low) from `docs/02` §2.
- [ ] **Contextual severity rules R1–R3** (S3 public ACL/policy downgraded when Block Public Access neutralises it; escalated to Critical when it doesn't) from `docs/07` §3.
- [ ] **Posture score formula** with weights 10/5/2/1, and that ERROR/N/A are excluded (`docs/07` §4).
- [ ] **Compliance score formula**: passed ÷ (passed + failed) mapped controls, per framework; control states Passed / Failed / Incomplete / Not assessed; non-certification disclaimer.
- [ ] **Risk acceptance** feature (justification, named person, expiry; official score unchanged, separate adjusted score) from `docs/07` §5.
- [ ] **Scan-error cause classification** (SCP, permissions boundary, resource policy, region not enabled, invalid credentials, missing permission, network) from `docs/07` §7 — and that it was added *because* of the real-AWS scan.
- [ ] **Remediation design**: console steps for 32/32 checks, CLI templates for 27/32, advisory only, never executed.
- [ ] **UI design**: screenshots of Connect page, Overview, Findings (with an expanded finding), Compliance, Scan errors tabs. Mention severity shown as glyph + word + colour, ARIA tabs, WCAG 2.1 AA contrast (`docs/08` redesign note).
- [ ] **Report design**: PDF sections (executive summary, severity classification, compliance score breakdown, findings, grouped remediation, scope and limitations), account ID redacted. Include a page or two of `docs/results/sample-report-scenario-a-moto.pdf` as a figure.

**Security design — REWRITE §4.2.7 and §4.4.3**
- [ ] **REMOVE**: X-API-Key authentication, marshmallow validation, "PostgreSQL only reachable inside the Docker network", "credentials passed as environment variables to the scanning engine".
- [ ] **ADD what was built** (`docs/11` §F "Security review summary", `docs/09` §6):
  - Code-level read-only guard (botocore `before-call` hook allows only `Describe*`/`Get*`/`List*` and `GenerateCredentialReport`).
  - No credential handling: only the profile name is stored; credential fields in requests are rejected (422).
  - API bound to 127.0.0.1, TrustedHost check (blocks DNS rebinding), strict CORS, JSON-only bodies.
  - Pydantic validation with `extra="forbid"`; ORM only, no raw SQL from input.
  - Output safety: React escaping, Jinja2 autoescape + CSP, ReportLab markup escaped, `nosniff`/`no-store` headers, account ID redacted in the PDF.
  - Wrong-account protection: scan fails if the profile now points to a different account.
  - **STRIDE threat model table** (`docs/03` §8).

**Simulation & testing (§4.3) — mostly REPLACE (or move to the new Testing chapter)**
- [ ] Replace **LocalStack** with **moto** everywhere (§4.3.1, §4.3.2, Table 4.3.3, §4.3.8 limitations).
- [ ] Remove the stray "z" at the end of §4.3.1's first paragraph; "Motoworks" → "moto works".
- [ ] **Table 4.3.1** uses CIS v2.0 numbers and scenarios that don't match the code (e.g. "Bucket versioning disabled = CIS 2.1.3", "inline AdministratorAccess = CIS 1.16"). Replace with the real Scenarios A/B/C and their exact failed checks (see §6 below), using CIS **v3.0.0** numbers.
- [ ] **Table 4.3.2 (99 tests, 88% coverage, one EC2 failure) — REMOVE.** Replace with the measured suite (see §6).
- [ ] §4.3.4 integration tests: "Flask test client + LocalStack" → **FastAPI TestClient + moto**.
- [ ] §4.3.5 simulation scores (31/44/38%, 72/78/75%, 12 seconds) — **REMOVE** and replace with measured values.
- [ ] §4.3.6 UAT, §4.4.1 Table 4.4.1, §4.5 Procedure Result — **REMOVE all claims that UAT was done**. "Three **rejected** SME scenarios" is also a typo.
- [ ] §4.3.8 Limitations: rewrite around moto's limits (cannot model root MFA or the root credential-report row, so CS-IAM-002/003 are unit-tested only) and the **SCP-blocked real account**.
- [ ] Boto3 retries: report says "maximum of three retries". The code uses **adaptive retry mode with max_attempts = 10** (`backend/cloudsentry/aws/session.py:25`). Fix the text.

**Implementation strategy (§4.4)**
- [ ] §4.4.2 Phase 3 cites "AWS Security Hub… CIS version 5.0… 40 controls". Make it clear CloudSentry maps to **v3.0.0**, and v5.0.0 is future work.
- [ ] "SCanning Engine" typos (×4) in §4.4.3.

**Conclusion of Ch4**
- [ ] Remove "The zero-false-positive result… is particularly significant" unless you rephrase it as an **emulator** result (Scenario C: 0 FAIL), not a real-world accuracy claim.
- [ ] Remove "multicloud support for Azure and GCP is part of our **second phase**" — it was not done. Move to Future Work.

---

## 6. NEW: Implementation and Testing & Results chapter(s)

### 6a. Implementation (ADD)
- [ ] Project layout table (README "Project layout").
- [ ] Short code walkthroughs with **small** snippets: a `@check("CS-…")` function, the read-only guard in `aws/session.py`, the score function in `scoring.py`/`compliance.py`, one collector. Screenshots of code are weaker than short captioned listings.
- [ ] Start-up integrity check: the engine refuses to start if code and catalogue disagree.
- [ ] Deviations from the FYP1 design, as a table with reasons (Flask→FastAPI, PostgreSQL→SQLite, API key→local-only access control, LocalStack→moto, Docker dropped, Gemini removed, browser-print PDF→ReportLab, Terraform→AWS CLI scripts, Alembic not adopted). Sources: `docs/04` §3, `docs/05` §4, `docs/08` §5, `docs/11` §B.
- [ ] Security issues found in the FYP1 prototype and fixed (hard-coded Gemini key, access-key CSV in the project folder, browser form collecting AWS secret keys, mock results) — `docs/01` §10. This shows secure-by-design thinking; keep the key values out of the report.

### 6b. Testing & Results (ADD — use only measured figures)
- [ ] **Automated tests** by suite (from `docs/11` §F, rerun before submission): Unit 189, API 49, Integration 9, Multi-account 20 → **267 passed, 0 failed**; **89% statement coverage**.
- [ ] **Static & dependency analysis**: bandit 0 High / 0 Medium / 4 Low (all false positives, explained); pip-audit 0; npm audit 0; ESLint clean.
- [ ] **Scenario tests (moto)** — replace the fake scenario table with:

| Scenario | PASS/FAIL/ERROR/N/A | Posture | CIS / NIST / ISO | Failed checks |
|---|---|---|---|---|
| A — public S3, user without MFA, SSH open, CloudTrail off | 35/6/0/5 | 79.8 | 81.0% / 45.5% / 50.0% | CS-S3-002 Crit, CS-S3-003 Crit, CS-S3-001 High, CS-IAM-006 High, CS-NET-001 High, CS-LOG-001 High |
| B — hardened except open network rules and KMS rotation off | 35/3/0/3 | 92.9 | 87.0% / 72.7% / 78.6% | CS-NET-001 High, CS-NET-002 High, CS-KMS-001 Med |
| C — fully secure | 38/0/0/3 | 100.0 | 100% / 100% / 100% | none |

- [ ] **Multi-account test** (`docs/12` Part 1): 4 emulated SME accounts in one installation, each gets exactly its expected failed checks, no cross-account data leakage, separate history, per-account PDFs. Include the results table and the observation that posture score alone can tie (92.9 vs 92.9) while framework scores differ.
- [ ] **Security testing of CloudSentry itself** (`docs/09` §6 table).
- [ ] **Browser end-to-end test** (connect → scan → dashboard → filters → compliance → PDF download, no console errors).
- [ ] **Real AWS scan** (`docs/09` §3): IAM and S3 listing worked; 14 results correctly reported as ERROR because an organization SCP blocked EC2/RDS/CloudTrail/S3-control; defect found and fixed (error-cause guidance); partial-score warning added. This is genuine real-world evidence — present it honestly, including what it did **not** prove.
- [ ] **Emulator tool validation** (`docs/results/emulator-tool-validation.md`): label it as validation of the evaluation tooling, **not** accuracy.
- [ ] **Requirements traceability table** FR-01…FR-18, NFR-01…06, SR-01…10 with Met/Partial/Not measured (`docs/10` §3).
- [ ] **Objectives vs outcome table** (`docs/10` §2).

### 6c. Evaluation results that are still outstanding
For each, either run it and report the measured result, or state clearly that it was not done and why:
- [ ] Detection accuracy on a real sandbox (precision, recall, FP/FN) — `docs/09` §5 procedure; targets ≥90% precision, ≥95% recall are **targets, not results**.
- [ ] Scan time on real AWS (median of ≥5 runs, 1 vs 2 regions) — NFR-02.
- [ ] Comparison with Prowler on the same account.
- [ ] Mapping accuracy review (`docs/results/mapping-review.csv`, 104 rows, ideally with your supervisor).
- [ ] Usability study / UAT (≥5 participants, tasks + SUS + time-to-first-scan, NFR-01) — check ethics approval first. Multi-account user-test procedure and forms are ready in `docs/12` Part 2.

---

## 7. Chapter 5 → final Conclusion chapter

- [ ] §5.1: "During the development cycle, we created CloudSentry… completion of all the features" — this was written in FYP1 before anything was built. Rewrite based on actual results.
- [ ] **REMOVE §5.3 "Plan for FYP 2"** (it's now done). Replace with:
  - [ ] **Objectives achievement** — one paragraph per objective, citing evidence.
  - [ ] **Contributions** — focused SME check set, ERROR never shown as PASS, three-framework mapping on every finding with non-certification language, read-only guard in code, transparent severity rubric and score.
  - [ ] **Challenges faced** — SCP-blocked real AWS account, moto limitations, Windows/AWS CLI seed-script issues, removal of insecure prototype code.
  - [ ] **Limitations** — copy and adapt `docs/10` §7 (AWS only, 32 checks, no reachability, author-defined ground truth, single user, no scheduling, no DB migrations, no frontend tests).
  - [ ] **Future work** — `docs/10` §8: remaining 6 checks, reachability analysis, scheduled scans + alerts, cross-account AssumeRole, authentication + PostgreSQL + Docker for shared deployment, Azure/GCP, optional AI explanations via backend (Gemini) using check metadata only, CIS v5.0.0 mapping.
- [ ] Final conclusion: state the measured outcomes and the open questions honestly (`docs/10` §9).

---

## 8. References

- [ ] **REMOVE** references no longer cited: AWS Open Source Blog Flask (2021), Pelisson et al. LocalStack (2022), Braun & Clarke (2006) unless you add a survey, NIST SP 800-190 (container security — not relevant now).
- [ ] **CHANGE** CIS AWS Foundations Benchmark **v2.0 (2023)** → **v3.0.0**.
- [ ] Moto reference author is "Hulse, S." with an old repo URL (`spulec/moto`); use `getmoto/moto` and the correct maintainers/year.
- [ ] **ADD**: FastAPI, Pydantic, SQLAlchemy, SQLite, React, Vite, ReportLab, Prowler (project repo), AWS Security Hub CSPM, AWS docs for `SecurityAudit`/`ViewOnlyAccess`, botocore event hooks, AWS Organizations SCPs, Brooke (1996) SUS if you run the usability study, OWASP/STRIDE (Shostack 2014) for the threat model, WCAG 2.1.
- [ ] Use one style (APA 7 or IEEE) everywhere. The list is numbered [1]–[30] but the text uses (Author, Year) — pick one, and make sure every in-text citation has an entry and vice versa.
- [ ] Gartner (2024) and Sysdig (2025) and Verizon (2023) are listed but not clearly cited in the text — cite or remove.

---

## 9. Appendices (ADD)

- [ ] A. Full check catalogue (32 implemented + 6 deferred) with mappings.
- [ ] B. Sample PDF report (`docs/results/sample-report-scenario-a-moto.pdf`).
- [ ] C. Test run output (pytest summary and coverage report).
- [ ] D. User guide (`docs/user-guide.md`) — installation and the read-only IAM setup.
- [ ] E. Ground truth file (`scripts/sandbox/ground_truth.yaml`) and seed/teardown description.
- [ ] F. Usability/UAT forms and consent form (if run); multi-account recording forms (`docs/12`).
- [ ] G. Supervisor meeting log, if your faculty requires one.

---

## 10. Things only you can do before final submission

- [ ] Get a sandbox AWS account without a blocking SCP, run the accuracy evaluation, and put the measured numbers in Ch6.
- [ ] Run the usability study (after checking ethics rules), or state clearly that it was not done.
- [ ] Review the framework mappings (ideally with your supervisor) and check CIS numbers against the official CIS v3.0.0 PDF.
- [ ] Confirm the revoked status of the old access keys and Gemini keys mentioned in `docs/README.md`.
- [ ] Check the three statistics on the landing page (`cloudsentry-demo.html`) against their original sources if you show it in the presentation.
- [ ] Decide whether the landing page (`cloudsentry-demo.html`) appears in the report. If it does, say it is a promotional page with **illustrative** sample data, not real scan results.
- [ ] Final proofread: consistent tense, SME vs SMB, figure/table numbering, every figure and table referenced in the text, no leftover placeholder text.
