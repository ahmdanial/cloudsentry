# CloudSentry — Project Documentation

| Phase | Document | Status |
|---|---|---|
| 1 Requirements Analysis and Research | [01-requirements-analysis.md](01-requirements-analysis.md) | Complete |
| 1 Check catalogue, mappings, severity rubric | [02-check-catalogue.md](02-check-catalogue.md) | Complete |
| 2 System Architecture and Database Design | [03-architecture-and-database.md](03-architecture-and-database.md) | Complete; later changes recorded in phase documents |
| 3 Cloud Integration and Scanning Engine | [04-phase3-scanning-engine.md](04-phase3-scanning-engine.md) | Complete |
| 4 Misconfiguration Detection and Compliance Mapping | [05-phase4-detection-and-compliance.md](05-phase4-detection-and-compliance.md) | Complete |
| Sandbox setup and permission check | [06-first-sandbox-scan.md](06-first-sandbox-scan.md) | Complete |
| 5 Risk Assessment and Remediation | [07-phase5-risk-and-remediation.md](07-phase5-risk-and-remediation.md) | Complete |
| 6 Dashboard and Report Generation | [08-phase6-dashboard-and-reporting.md](08-phase6-dashboard-and-reporting.md) | Complete, including redesign and landing page (verified 2026-11-25) |
| 7 Integration and Testing | [09-phase7-integration-and-testing.md](09-phase7-integration-and-testing.md) | Tests complete; **sandbox evaluation outstanding** |
| 8 Final Evaluation | [10-final-evaluation.md](10-final-evaluation.md) | Draft; **measured results outstanding** |
| Technical audit (2026-12-06) | [11-technical-audit.md](11-technical-audit.md) | Complete; lists deviations from the FYP report and remaining tasks |
| Multi-account user testing | [12-multi-account-user-testing.md](12-multi-account-user-testing.md) | Automated 4-account test done; real-account user testing **to be run** |
| User guide | [user-guide.md](user-guide.md) | Complete |
| Evaluation outputs | [results/](results/) | Emulator tool validation and mapping review sheet |

## What only the project owner can complete

These need your AWS account, other people or your institution. None can be finished, or truthfully claimed, without you.

- [ ] **Get a sandbox AWS account with no blocking SCP.** The account scanned so far denies EC2, RDS, CloudTrail and account-level S3 calls through an organization policy, so it can't host the evaluation. Set a billing alarm.
- [ ] **Run the evaluation:** [procedure](09-phase7-integration-and-testing.md#5-accuracy-evaluation-procedure-to-be-run-by-the-project-owner), then copy the results into [10-final-evaluation.md](10-final-evaluation.md) §4.
- [ ] **Review the mappings:** complete `results/mapping-review.csv`, ideally with your supervisor as second reviewer.
- [ ] **Check the CIS numbers against the official PDF.** They have been cross-checked against AWS Security Hub and Prowler sources only.
- [ ] **Run the usability study** ([§5](10-final-evaluation.md#5-usability-evaluation-to-be-measured)), checking your institution's rules for human participants.
- [ ] **Confirm the real scan's IAM findings in the console**, and fix them if real: root MFA off, no password policy, policies attached directly to users.
- [ ] **Security clean-up:**
  - Confirm that the keys from the deleted `SecureInsight_accessKeys.csv` and both Gemini keys are revoked.
  - Rotate the access key of the IAM user used in the real scan if it came from that CSV.
  - Scan with the read-only profile, not `cloudsentry-admin`.
- [ ] **Review the PDF layout** of a printed report.
- [ ] **Check the landing page's three statistics** (Gartner 2019, Verizon DBIR 2019, IBM 2018) against the original publications. Remove any you can't confirm. See [08 §8.2](08-phase6-dashboard-and-reporting.md#82-landing-page-cloudsentry-demohtml).
- [ ] **Run gitleaks** before publishing the repository. The folder is not yet a git repository.
