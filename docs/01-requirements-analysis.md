# CloudSentry — Phase 1: Requirements Analysis and Research

**Project:** CloudSentry: Automated Cloud Security Misconfiguration and Compliance Assessment Tool for Small and Medium Enterprises (SMEs)
**Document status:** v1.0 — Phase 1 deliverable. Implementation status of each requirement: `10-final-evaluation.md` §3.
**Decided technology baseline:** Python 3.11+ / FastAPI / boto3 backend, SQLite (SQLAlchemy) persistence, existing React + Vite frontend rewired to the API, AWS credentials supplied only through a local AWS named profile.

---

## 1. Problem Statement

SMEs adopt public cloud for its elasticity and low capital cost, but the shared responsibility model leaves configuration security with the customer. Misconfigurations such as publicly readable storage, over-privileged identities and internet-exposed administration ports are a leading cause of cloud data exposure. SMEs typically lack a dedicated security function and cannot justify enterprise Cloud Security Posture Management (CSPM) licences. CloudSentry addresses this gap with a self-hosted, read-only assessment tool that detects a defined set of AWS misconfigurations, maps them to recognised frameworks, and explains remediation in language a non-specialist administrator can act on.

## 2. Objectives and Traceability

| ID | Objective (from proposal) | Satisfied by requirements |
|----|---------------------------|---------------------------|
| O1 | Design and develop an automated tool capable of detecting cloud security misconfigurations | FR-01 – FR-08, FR-12 |
| O2 | Implement compliance assessment based on established frameworks (CIS, NIST, ISO/IEC 27001) | FR-09 – FR-11 |
| O3 | Provide a user-friendly interface for SMEs to monitor and improve security posture | FR-13 – FR-18, NFR-01 |

## 3. Stakeholders

| Stakeholder | Interest |
|-------------|----------|
| SME IT administrator / owner (primary user) | Understand what is insecure, how serious it is, and how to fix it, without deep security expertise |
| SME management | A concise posture summary and report for decision-making and audit preparation |
| External auditor / consultant (secondary) | Traceable evidence linking each finding to a rule and a framework control |
| Academic supervisor / examiner | Defensible design, honest evaluation, reproducible results |

## 4. Functional Requirements

| ID | Requirement | Priority |
|----|-------------|----------|
| FR-01 | The system shall connect to an AWS account using a locally configured AWS named profile and verify identity via `sts:GetCallerIdentity` before scanning. | Must |
| FR-02 | The system shall enumerate in-scope resources (IAM, S3, EC2 security groups / NACLs / VPCs, EBS, RDS, CloudTrail, AWS Config, IAM Access Analyzer) across user-selected regions. | Must |
| FR-03 | The system shall detect insecure S3 storage permissions and public access (ACLs, bucket policies, Block Public Access settings, insecure transport). | Must |
| FR-04 | The system shall detect IAM weaknesses: root account risks, missing MFA, stale and unrotated credentials, and policies granting excessive (`*:*`) privileges. | Must |
| FR-05 | The system shall assess network security configuration: security groups and NACLs exposing administrative or database ports to the internet, default security group usage, IMDSv1, VPC flow logging. | Must |
| FR-06 | Every check shall be implemented as a discrete, versioned rule with a unique identifier, so each finding is traceable to the rule that produced it. | Must |
| FR-07 | Each check result shall record status (`PASS`, `FAIL`, `ERROR`, `NOT_APPLICABLE`), resource ARN/identifier, region and the configuration evidence evaluated. | Must |
| FR-08 | API errors (e.g. `AccessDenied`, throttling, disabled region) shall be recorded as `ERROR` and **never** reported as `PASS`. | Must |
| FR-09 | Each check shall be mapped to CIS AWS Foundations Benchmark control(s) where an equivalent control exists. Checks without a CIS equivalent shall be labelled "CloudSentry extension". | Must |
| FR-10 | Each check shall be mapped to NIST Cybersecurity Framework 2.0 subcategories and ISO/IEC 27001:2022 Annex A controls. | Must |
| FR-11 | The system shall compute per-framework coverage statistics (controls assessed, passed, failed) and state explicitly that these are **mapping indicators, not certification or audit opinions**. | Must |
| FR-12 | Each failed check shall be assigned a severity (Critical, High, Medium, Low) using the documented rubric in `02-check-catalogue.md`. | Must |
| FR-13 | Each failed check shall present actionable remediation: plain-language explanation, AWS Console steps and an equivalent AWS CLI command. Remediation shall be advisory only. | Must |
| FR-14 | The dashboard shall display posture score, findings by severity, findings by category, and framework coverage for the latest scan. | Must |
| FR-15 | The dashboard shall show posture trend across historical scans of the same account. | Should |
| FR-16 | Users shall be able to filter and search findings by severity, service, status, region and framework. | Should |
| FR-17 | The system shall generate a downloadable assessment report (HTML and PDF) containing executive summary, methodology, findings, mappings, remediation, scan errors and limitations. | Must |
| FR-18 | Users shall be able to mark a finding as "risk accepted" with a justification, excluded from the score but retained in reports. | Could |

## 5. Non-Functional Requirements

| ID | Requirement | Measure |
|----|-------------|---------|
| NFR-01 | Usability | An SME administrator can run a first scan by following the README in ≤ 15 minutes (evaluated with a short usability walkthrough / SUS questionnaire). |
| NFR-02 | Performance | A full scan of the controlled test account (≈ 30–50 resources, 2 regions) completes in under 3 minutes; actual time is measured, not assumed. |
| NFR-03 | Accuracy | Target recall ≥ 95 % and precision ≥ 90 % on the controlled ground-truth test environment (targets, not claims — see §8). |
| NFR-04 | Maintainability | Checks are independent modules; adding a check requires no change to the engine core. Automated unit tests per check. |
| NFR-05 | Portability | Runs on Windows, macOS and Linux with Python 3.11+ and Node.js 20+. |
| NFR-06 | Reliability | A failure in one service or region does not abort the whole scan; the scan finishes with status `partial` and lists the errors. |

## 6. Security Requirements (secure-by-design)

| ID | Requirement |
|----|-------------|
| SR-01 | **Read-only access.** CloudSentry shall operate with the AWS managed policies `SecurityAudit` and `ViewOnlyAccess` only. No code path calls mutating AWS APIs (`Create*`, `Put*`, `Delete*`, `Update*`, `Attach*` etc.). The single exception is `iam:GenerateCredentialReport`, which creates a read-only report and is included in `SecurityAudit`. |
| SR-02 | **No credential handling by the application.** AWS credentials are resolved by boto3 from the local profile (`~/.aws`), AWS IAM Identity Center (SSO), or environment. The application never accepts, stores, logs or transmits access keys; the database stores only the profile *name*. |
| SR-03 | **No hardcoded secrets.** No API keys or credentials in source code, config files committed to version control, or frontend bundles. Secret scanning (gitleaks) runs before each commit/release. |
| SR-04 | **No automated remediation.** CloudSentry recommends changes; it never applies them. Any future remediation feature would require explicit, per-action user authorisation and separate write credentials (out of scope). |
| SR-05 | **Local exposure only by default.** The API binds to `127.0.0.1`; CORS allows only the local frontend origin. |
| SR-06 | **Sensitive evidence minimisation.** Evidence stored with findings is limited to the configuration attributes the rule evaluated; no object contents, secrets or full credential reports are persisted. |
| SR-07 | **Input validation.** All API inputs validated via Pydantic schemas; database access through the ORM with parameterised queries. |
| SR-08 | **Report output safety.** Report templates auto-escape all resource-derived strings (bucket names, tags and policy text are attacker-controllable). |
| SR-09 | **Dependency hygiene.** Pinned dependencies; `pip-audit` and `npm audit` run as part of testing. |
| SR-10 | **Honest compliance language.** UI and reports state that framework mappings indicate alignment of technical configuration only and do not constitute CIS certification, ISO/IEC 27001 certification or a NIST assessment. |

## 7. Scope, Constraints and Assumptions

**In scope:** AWS only; IAM, S3 (plus EBS/RDS storage encryption and exposure), VPC networking (security groups, NACLs, flow logs, IMDS), foundational logging (CloudTrail, AWS Config) because CIS and NIST CSF "Detect" depend on it; CIS AWS Foundations Benchmark, NIST CSF 2.0, ISO/IEC 27001:2022 Annex A mappings; reporting; single-user, self-hosted deployment.

**Out of scope:** Azure/GCP; workload/OS vulnerability scanning; runtime threat detection; automated remediation; multi-tenant SaaS hosting; AWS Organizations-wide scanning; formal compliance certification.

**Constraints:** academic timeline; AWS Free Tier budget for the test environment; author is a single developer.

**Assumptions (to be validated in Phase 3):**
- The `SecurityAudit` + `ViewOnlyAccess` managed policies grant every read API the checks require. Any API that returns `AccessDenied` in testing will be documented and the check result recorded as `ERROR` (FR-08).
- CIS control identifiers in the catalogue are taken from **CIS Amazon Web Services Foundations Benchmark v3.0.0**. They have been cross-checked against the AWS Security Hub CSPM mapping table and Prowler's public CIS v3.0 file. They should still be confirmed against the official PDF (free download from cisecurity.org after registration) before the final report, because control numbering changes between benchmark versions.

**Outcome of these assumptions:** see `06-first-sandbox-scan.md` (paper check of permissions) and `09-phase7-integration-and-testing.md` §3 (first real scan).

## 8. Evaluation Plan (defined now, executed in Phase 7)

**Controlled test environment.** A dedicated AWS sandbox account (never a production account) provisioned by AWS CLI scripts (`scripts/sandbox/seed.sh` and `teardown.sh`; Terraform was originally planned, but plain scripts needed no extra tool and their safety checks could be tested end to end) with two resource sets:

1. *Secure baseline* — resources configured to pass each applicable check.
2. *Intentionally misconfigured* — at least one resource per check designed to fail it (e.g. a bucket with a public-read ACL containing only a dummy text file; a security group allowing `0.0.0.0/0:22` attached to no running instance).

Safety controls for the test environment: no real data, budget alarm, no long-running compute, resources tagged `Project=cloudsentry-test` where supported and destroyed after each test run.

**Ground truth.** `scripts/sandbox/ground_truth.yaml` lists, per resource, which checks are expected to `PASS`/`FAIL`, derived from the seed script before scanning.

**Metrics.**

| Metric | Definition |
|--------|------------|
| True positive (TP) | Expected FAIL, reported FAIL |
| False positive (FP) | Expected PASS, reported FAIL |
| False negative (FN) | Expected FAIL, reported PASS or not reported |
| Precision | TP / (TP + FP) |
| Recall (detection rate) | TP / (TP + FN) |
| Scan execution time | Wall-clock, median of 5 runs, per region count |
| Error rate | ERROR results / total results |
| Mapping accuracy | Proportion of CIS/NIST/ISO mappings confirmed correct by manual review against source documents (ideally a second reviewer, e.g. supervisor) |
| Report correctness | Every finding in the database appears in the report with identical status, severity and resource; counts reconcile |

**Comparative baseline.** Run Prowler (open-source CSPM) against the same environment and compare overlapping checks to cross-validate CloudSentry results. Disagreements are investigated and documented, not hidden.

All results will be reported exactly as measured, including failures and limitations.

## 9. Related Tools (research summary)

| Tool | Type | Relevance / gap for SMEs |
|------|------|--------------------------|
| AWS Security Hub (CSPM) | AWS native, paid per check | Strong coverage including CIS standard; cost scales with resources and requires AWS Config; console-centric, findings are technical rather than SME-oriented |
| Prowler | Open-source CLI (Python) | Broad checks and many frameworks; output aimed at security engineers; large check set can overwhelm non-specialists |
| ScoutSuite | Open-source multi-cloud auditor | Static HTML report; less active maintenance |
| Commercial CSPM (Wiz, Prisma Cloud, Orca) | SaaS | Comprehensive but priced for enterprises |

**CloudSentry's intended contribution:** a deliberately focused check set with SME-oriented explanations, traceable three-framework mapping on every finding, explicit separation of `ERROR` from `PASS`, and a transparent, documented severity rubric and posture score. These are design goals; their effectiveness is to be demonstrated in Phase 7.

## 10. Phase 1 Security Issues Identified in the Existing Workspace

| Issue | Risk | Action |
|-------|------|--------|
| A file named `SecureInsight_accessKeys.csv` exists in the project root | Long-lived AWS access keys stored in plaintext in the project folder; leakage if the folder is shared or committed | Delete the file; deactivate/rotate the keys in IAM; use `aws configure sso` or a profile in `~/.aws` instead |
| `cloudsentry-sme/src/App.jsx` contains a hardcoded Google (Gemini) API key and calls the API from the browser | Key is exposed to anyone who loads the page | Rotate the key; remove client-side call (any LLM feature, if retained, must be proxied by the backend with the key from an environment variable) |
| The existing UI collects AWS Access Key ID and Secret Access Key in a browser form | Violates SR-02 | Remove the form; the UI selects a profile name only |
| The existing UI displays hardcoded mock scan results with a simulated progress animation | Could be mistaken for working detection | Replace with real API data in Phase 6; mock data must not be used in evaluation |
