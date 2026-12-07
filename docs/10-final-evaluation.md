# CloudSentry — Phase 8: Final Evaluation

**Document status:** Draft for the final report. Sections marked **[TO BE MEASURED]** cannot be completed until the procedure in `09-phase7-integration-and-testing.md` §5 has been run on a sandbox AWS account. No figure may be entered without a source in `docs/results/`.

## 1. Summary

CloudSentry is a self-hosted tool that assesses an AWS account for security misconfigurations using read-only access. It evaluates 32 automated checks across IAM, S3, EC2, CloudTrail, RDS and KMS, classifies findings by severity, maps them to the CIS AWS Foundations Benchmark v3.0.0, NIST Cybersecurity Framework 2.0 and ISO/IEC 27001:2022 Annex A, and presents the results in a dashboard and an assessment report with remediation guidance.

The system has been implemented and integrated, and it passes its automated test suite. It has been run against a real AWS account, where identity, IAM and bucket-listing collection worked, and where an organization policy blocked the remaining services. Detection accuracy on real AWS has not yet been measured.

## 2. Objectives

| Objective | Outcome | Evidence | Outstanding |
|---|---|---|---|
| O1. Design and develop an automated tool capable of detecting cloud security misconfigurations | Implemented | 32 checks; 247 automated tests (89% coverage); emulator and moto scenario validation; partial real-AWS scan | Accuracy measurement on real AWS |
| O2. Implement compliance assessment based on established frameworks | Implemented as technical mapping, not certification | 104 validated mappings; per-control coverage; disclaimer in the API, UI and report | Mapping review; check against the licensed CIS document |
| O3. Provide a user-friendly interface for SMEs | Implemented | Dashboard, guided setup, plain-language remediation, report | Usability study |

## 3. Requirements Traceability

Status: **Met** = implemented and verified at the level stated. **Partial** = see note. "Emulator" means not yet verified on real AWS.

### Functional requirements

| ID | Requirement (abridged) | Status | Verified at | Note |
|---|---|---|---|---|
| FR-01 | Connect by named profile and verify identity | Met | Real AWS | |
| FR-02 | Enumerate in-scope resources | Partial | Real AWS: IAM, S3 listing. Emulator: EC2/VPC, RDS, CloudTrail. | AWS Config and IAM Access Analyzer are not collected, as their checks are not in the first version |
| FR-03 | Detect insecure S3 permissions and public access | Met | Emulator | No bucket existed in the real account |
| FR-04 | Detect IAM weaknesses | Met | Real AWS (results unconfirmed); unit tests | |
| FR-05 | Assess network configuration | Met | Emulator | Blocked by SCP in the real account |
| FR-06 | Discrete, identified rules | Met | Automated | Start-up refuses a mismatch between code and catalogue |
| FR-07 | Record status, resource, region and evidence | Met | Real AWS | |
| FR-08 | Errors never reported as PASS | Met | Real AWS | Observed: 14 `ERROR` results |
| FR-09 | CIS mapping, or labelled extension | Met | Automated | Numbers cross-checked against AWS and Prowler sources |
| FR-10 | NIST CSF and ISO mappings | Met | Automated | Accuracy review outstanding |
| FR-11 | Coverage with a non-certification statement | Met | Automated, browser | |
| FR-12 | Severity classification | Met | Automated | Not validated by an independent expert |
| FR-13 | Actionable remediation, advisory only | Partial | Automated, browser | Console steps for all 32; CLI templates for 27. Commands not yet run on AWS. |
| FR-14 | Dashboard summary | Met | Browser | |
| FR-15 | Trend across scans | Met | Browser | Trend needs two or more scans |
| FR-16 | Filter and search | Met | Browser | Buttons for status, severity and category; region and framework through search |
| FR-17 | Report in HTML and PDF | Met | Automated, visual | HTML is generated; the PDF is generated server-side (ReportLab) and was inspected visually (Scenario A, 5 pages). See `11-technical-audit.md`. |
| FR-18 | Risk acceptance | Met | Automated | |

### Non-functional requirements

| ID | Requirement | Status | Note |
|---|---|---|---|
| NFR-01 | First scan in ≤ 15 minutes (SUS walkthrough) | **Not measured** | §5 |
| NFR-02 | Full scan of the test account < 3 minutes | **Not measured** | The 9.6 s real scan had most services blocked and cannot be used |
| NFR-03 | Recall ≥ 95%, precision ≥ 90% (targets) | **Not measured** | §4 |
| NFR-04 | Maintainability | Met | Adding a check needs a catalogue entry, a function and tests, with no engine change |
| NFR-05 | Portability | Partial | Run on Windows only. Code is not platform-specific, but macOS and Linux are untested. |
| NFR-06 | One failure does not abort the scan | Met | Observed on real AWS |

### Security requirements

| ID | Requirement | Status | Evidence |
|---|---|---|---|
| SR-01 | Read-only access | Met | Code guard tested; SecurityAudit coverage checked on paper (`06-first-sandbox-scan.md`) |
| SR-02 | No credential handling by the application | Met | Only a profile name is stored; credential fields rejected |
| SR-03 | No hardcoded secrets | Met, with action | The earlier hardcoded key and exposed key file were removed. Pattern scan clean; rerun with gitleaks before publishing. |
| SR-04 | No automated remediation | Met | No mutating code path |
| SR-05 | Local exposure only | Met | Bound to localhost; CORS and Host validation tested |
| SR-06 | Evidence minimisation | Met | Configuration values only; policy documents are not stored |
| SR-07 | Input validation | Met | Tested |
| SR-08 | Report output safety | Met | Autoescaping and CSP tested |
| SR-09 | Dependency hygiene | Met | Audits run on 2026-11-25: no known vulnerabilities in Python or npm dependencies |
| SR-10 | Honest compliance language | Met | Disclaimer tested |

## 4. Evaluation Results

### 4.1 Detection accuracy **[TO BE MEASURED]**

Source: `results/aws-accuracy.md`. Targets from NFR-03 are goals, not results.

| Metric | Target | Result |
|---|---|---|
| TP / FN / FP / TN / Unevaluated | | **[TO BE MEASURED]** |
| Precision | ≥ 90% | **[TO BE MEASURED]** |
| Recall | ≥ 95% | **[TO BE MEASURED]** |
| False positive rate | | **[TO BE MEASURED]** |
| False negative rate | | **[TO BE MEASURED]** |
| Report correctness | All reconcile | **[TO BE MEASURED]** |

### 4.2 Scan execution time **[TO BE MEASURED]**

Source: `results/aws-timing.md`.

| Regions | Runs | Median | Min | Max |
|---|---|---|---|---|
| 1 | ≥ 5 | **[TO BE MEASURED]** | | |
| 2 | ≥ 5 | **[TO BE MEASURED]** | | |

### 4.3 Comparison with Prowler **[TO BE MEASURED]**

Source: `results/aws-prowler.md`. Explain each disagreement, because the tools define some checks differently.

### 4.4 Compliance mapping accuracy **[TO BE MEASURED]**

Source: completed `results/mapping-review.csv`.

Completed so far: every CIS number CloudSentry maps was cross-checked on 2026-11-03/04 against the AWS Security Hub CSPM mapping table, except 1.7, 1.13 and 1.16, which that table does not list. Those three, and the others where available, were checked by number and title against Prowler's public `cis_3.0_aws.json`. Both are secondary sources; the licensed CIS document remains authoritative. NIST and ISO mappings are the author's judgement and have not been independently reviewed.

### 4.5 Evidence available now

| Evidence | Source | Can be cited as |
|---|---|---|
| 247 automated tests pass (2026-12-06) | `11` §F | Software verification |
| Real scan: identity, IAM and bucket listing worked; 14 blocked results were reported as `ERROR` | `09` §3 | Real-AWS behaviour, with the limits stated there |
| Emulator validation of the procedure | `results/emulator-tool-validation.md` | Tool validation only, **not accuracy** |

## 5. Usability Evaluation **[TO BE MEASURED]**

Suggested minimum: five participants with IT responsibility but no cloud security specialism, using a sandbox account prepared in advance.

1. **Tasks:** connect the account; run a scan; name the most serious finding; find how to fix it; find the status of CIS 2.1.4; download a report.
2. **Measures:** task completion, time to first scan (NFR-01 target: ≤ 15 minutes), and the System Usability Scale questionnaire.
3. **Ethics:** check your institution's requirements for human-participant research before starting.

## 6. Discussion

**Design decisions that proved useful.** Separating collection from evaluation allowed every rule to be tested without AWS. Treating failed collection as `ERROR` was validated by the first real scan: a naive implementation would have reported a mostly blocked account as clean. A scan that could otherwise have misled the user instead gave an accurate account of what it could not see.

**Lessons from real data.** Emulator testing could not have revealed the SCP denial, the misleading error guidance or the misleading partial score. Real-environment testing is essential, and it remains the main outstanding work.

**Position relative to existing tools.** CloudSentry has far fewer checks than Prowler or AWS Security Hub, and this project does not claim to match their coverage. Its intended value is a focused check set, explanations written for non-specialists, explicit handling of what could not be assessed, and transparent rules. Whether SMEs find this more useful has not been tested.

## 7. Limitations

**Scope**
- AWS only, with 32 checks. Many CIS controls are not assessed, and these are shown as "Not assessed".
- The NIST and ISO lists contain selected controls with a technical aspect, not the full frameworks.
- `CS-LOG-001` does not inspect event selectors, so it does not confirm that read and write management events are recorded.
- Six planned checks were not implemented (`CS-IAM-012` to `014`, `CS-S3-006`, `CS-S3-008`, `CS-LOG-003`).

**Analysis**
- Severity is per configuration, with no end-to-end reachability analysis.
- Severity and mappings reflect the author's judgement, with no independent expert validation.
- Results reflect a single point in time; scans are started manually, with no scheduling or alerting.

**Implementation**
- Single user, local deployment, no authentication on the local API.
- Sequential collection. Performance on large accounts is unknown.
- No database migrations; a schema change needs the database to be recreated.
- No automated frontend tests.

**Threats to validity of the evaluation**
- The ground truth and the rules share one author, which can create shared blind spots. The Prowler comparison and second mapping reviewer reduce but do not remove this.
- A small, seeded test set says little about real-world recall.
- Sandbox accounts are simpler than production accounts.
- `SecurityAudit` is a changing AWS-managed policy; coverage was checked against version v94.

## 8. Future Work

1. Complete the remaining checks and add event selector inspection.
2. Reachability analysis, such as whether an exposed security group is attached to a running, internet-routable resource.
3. Scheduled scans with notifications, and cross-account `AssumeRole` for consultants serving several SMEs.
4. Authentication and PostgreSQL for shared deployment, with database migrations.
5. Azure and Google Cloud support.
6. Optional explanations from an AI model through a backend endpoint, sending check metadata only.
7. Update the mappings to CIS AWS Foundations v5.0.0, which AWS now recommends.

## 9. Conclusion

CloudSentry meets its implementation goals: an integrated, read-only assessment tool with traceable detection rules, severity classification, framework mapping, remediation guidance, a dashboard and reporting, all clearly separated from any claim of certification. Whether it detects misconfigurations accurately on real AWS, and whether SMEs find it usable, are research questions that remain open until the planned evaluation has been carried out.

> **Before submission:** replace this conclusion's final sentence with the measured findings. If targets were missed, say so and explain why. An honest shortfall is defensible; an unsupported figure is not.
