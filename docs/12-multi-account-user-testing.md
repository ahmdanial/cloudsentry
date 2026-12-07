# CloudSentry — Multi-Account User Testing

**Date:** 2026-12-07
**Purpose:** show that CloudSentry gives each AWS account its own correct result: different configurations produce different findings and scores, and no account's data shows up in another account's results or report.

This document has two parts:

1. **Automated multi-account test** (done). Four emulated SME accounts are scanned in one CloudSentry installation. The results below are measured.
2. **User testing on real AWS accounts** (to be run by the project owner and testers). It gives the procedure, test cases and recording forms.

---

## Part 1 — Automated multi-account test (moto)

**Test file:** `backend/tests/integration/test_multi_account.py` (20 tests). The same four accounts are available interactively with `python -m cloudsentry --demo` (profiles `demo-retail-shop`, `demo-dental-clinic`, `demo-accounting-firm`, `demo-tech-startup`).

**Run it:**

```powershell
cd C:\Users\ahmad\Documents\Project\FYP\backend
```

```powershell
.venv\Scripts\python.exe -m pytest -q -s tests\integration\test_multi_account.py
```

**Set-up.** Four AWS accounts are emulated with moto. Each has its own 12-digit account ID and is reached with `sts:AssumeRole`, which works the same way as a separate AWS profile or SSO account. All four start from the same hardened baseline used by Scenarios A–C. Each then gets different misconfigurations:

| Account (profile) | AWS account ID | Misconfigurations introduced |
|---|---|---|
| Retail shop (`retail-shop`) | 123456789012 | Public S3 bucket, account Block Public Access off, console user without MFA, SSH open to the internet, no CloudTrail |
| Dental clinic (`dental-clinic`) | 111111111111 | SSH open to 0.0.0.0/0, RDP open to ::/0, KMS key rotation off |
| Accounting firm (`accounting-firm`) | 222222222222 | None (fully hardened) |
| Tech startup (`tech-startup`) | 333333333333 | Console user without MFA, RDP open to ::/0, KMS key rotation off |

All four accounts are registered in **one** CloudSentry database and scanned one after the other through the real API.

### Measured results (2026-12-07)

| Account | PASS | FAIL | ERROR | N/A | Posture | CIS | NIST CSF | ISO 27001 | Open findings | Failed checks |
|---|---|---|---|---|---|---|---|---|---|---|
| Retail shop | 35 | 6 | 0 | 5 | 79.8 | 81.0% | 45.5% | 50.0% | Critical 2, High 4 | CS-IAM-006, CS-LOG-001, CS-NET-001, CS-S3-001, CS-S3-002, CS-S3-003 |
| Dental clinic | 35 | 3 | 0 | 3 | 92.9 | 87.0% | 72.7% | 78.6% | High 2, Medium 1 | CS-KMS-001, CS-NET-001, CS-NET-002 |
| Accounting firm | 38 | 0 | 0 | 3 | 100.0 | 100% | 100% | 100% | none | none |
| Tech startup | 35 | 3 | 0 | 3 | 92.9 | 87.0% | 63.6% | 71.4% | High 2, Medium 1 | CS-IAM-006, CS-KMS-001, CS-NET-002 |

### What the tests check

| Test | Result |
|---|---|
| Each profile resolves to its own AWS account ID | Pass |
| Each account gets **exactly** its expected failed checks, with no false positives or misses across all 32 checks (×4) | Pass |
| The four accounts produce four different results | Pass |
| No result names another account's ID or resources (×4) | Pass |
| Scan history is separate per account (×4) | Pass |
| Each PDF shows only its own account's name and findings, with the account ID redacted (×4) | Pass |
| Scores rank the accounts by security (the secure account scores 100%, the others below 100%) | Pass |

**Total:** 20 passed. Full backend suite: **267 passed, 0 failed** (116 s).

**Observation.** The dental clinic and the tech startup have the same **posture score** (92.9). The posture score depends only on the severity mix, and both have 2 High + 1 Medium findings. Their **framework scores differ** because their failed checks map to different controls. For example, the startup's missing MFA (CS-IAM-006) lowers NIST to 63.6% and ISO to 71.4%. So the posture score alone does not tell accounts apart. The findings list and the compliance breakdown do.

**Emulator limits.** moto always reports root MFA as off, and its credential report has no root row. The test sets root MFA on in every account, and CS-IAM-003 is N/A. The same limits apply to Scenarios A–C.

---

## Part 2 — User testing on real AWS accounts

### Prerequisites

- **Two or more AWS accounts** with no production data: sandbox accounts, or accounts in an AWS Organization. Use different configurations, for example one hardened and one seeded with known issues.
- **A read-only identity in each account** with only `SecurityAudit` and `ViewOnlyAccess`, and one local profile per account (`cloudsentry-a`, `cloudsentry-b`, …). See [user-guide.md](user-guide.md) section 2.
- **Known issues, optional.** To plant known issues in a sandbox, use `scripts/sandbox/seed.sh` with different tiers per account. For example, account A gets `--public --trail` and account B gets the base tier only. Then compare with `scripts/sandbox/ground_truth.yaml`. Run `teardown.sh` afterwards. `--compute` is billed.
- **Write the configuration down before scanning.** Before each scan, the tester records what they know is configured in that account. This is the *expected* result.

> Privacy: don't write full 12-digit account IDs on the forms. Use labels such as "Account A" and keep the mapping private.

### Test cases

| ID | Test case | Steps | Expected result |
|---|---|---|---|
| UT-01 | Add first account | Connect page → name "Account A", profile `cloudsentry-a`, region → *Verify & add* | Account is added, showing a 12-digit ID that matches `aws sts get-caller-identity --profile cloudsentry-a` |
| UT-02 | Add second account | Repeat with "Account B" / `cloudsentry-b` | A second account appears with a **different** ID |
| UT-03 | Scan each account | Run a scan on A, then on B | Both scans finish. Progress is shown. Any errors appear under *Scan errors*, never as PASS |
| UT-04 | Results match each account | Compare each account's *Findings* with the expected list written down beforehand | Every expected issue is found, and nothing is reported that doesn't exist |
| UT-05 | Results differ between accounts | Compare A and B: failed checks, severities, posture, compliance % | The results differ wherever the configurations differ |
| UT-06 | No mixing of data | Open A's dashboard, then B's (*← Accounts*) | Each dashboard shows only its own account's resources (bucket names, instance IDs, users) |
| UT-07 | Separate scan history | Rescan A; check the history of A and B | A shows 2 scans and B still shows 1 |
| UT-08 | PDF per account | *Download PDF report* for A and for B | Each PDF names its own account, lists its own findings and shows `[account-id]` in place of the ID |
| UT-09 | Fix and rescan | In AWS, fix **one** finding in A yourself (for example enable rotation on a KMS key), then rescan A | That finding becomes PASS and the scores rise. B is unchanged. CloudSentry itself never changes AWS |
| UT-10 | Read-only proof (optional) | In CloudTrail Event history for A, filter by the scanning identity | Only read events (`Describe*`, `Get*`, `List*`, `GenerateCredentialReport`) appear |

### Recording form — one per account per tester

| Field | Value |
|---|---|
| Tester / date | |
| Account label (A, B, …) | |
| Configuration summary (expected issues) | |
| Scan duration (s) | |
| PASS / FAIL / ERROR / N/A | |
| Posture score | |
| CIS / NIST / ISO % | |
| Open findings by severity | |
| Expected issues found (true positives) | |
| Reported but not present (false positives) | |
| Present but not reported (false negatives) | |
| Checks in ERROR, and the reason | |
| UT-01 … UT-10 pass/fail | |
| Comments | |

### Cross-account comparison — fill in after all scans

| Account | Configuration | FAIL | Posture | CIS | NIST | ISO | Critical | High | Medium | Low | Same as expected? |
|---|---|---|---|---|---|---|---|---|---|---|---|
| A | | | | | | | | | | | |
| B | | | | | | | | | | | |
| C | | | | | | | | | | | |

**Accuracy per account:** precision = TP ÷ (TP + FP) and recall = TP ÷ (TP + FN), from the recording form. To compute them automatically against `ground_truth.yaml`, use the evaluation procedure in [09-phase7-integration-and-testing.md](09-phase7-integration-and-testing.md#5-accuracy-evaluation-procedure-to-be-run-by-the-project-owner).

### Short feedback questions for each tester (1 = strongly disagree … 5 = strongly agree)

1. I could tell which account's results I was looking at.
2. The findings matched what I know about the account.
3. The explanation of each failed check was clear.
4. The remediation steps were clear enough to act on.
5. The PDF report would be useful to share with a manager.
6. Comparing two accounts' compliance scores was easy.

Free text: what was confusing, and what was missing?

> Results from Part 2 must be recorded as measured. Do not estimate them. Copy the completed tables into [10-final-evaluation.md](10-final-evaluation.md) and the FYP report.
