# CloudSentry — Phase 7: System Integration and Testing

**Document status:** v1.0. The automated testing and tool validation are complete. **The accuracy evaluation on a real sandbox has not yet been run**; §5 is the procedure.
**Code:** `backend/tests/`, `backend/cloudsentry/evaluation/`, `scripts/sandbox/`

## 1. Test Strategy

| Level | Environment | What it can establish | What it cannot establish |
|---|---|---|---|
| Unit | Crafted snapshots | Each rule behaves as specified, including edge cases | Whether the rule matches real AWS behaviour |
| Integration and API | moto emulator | Collectors, pipeline, persistence and API work together | Real AWS response details, permissions, performance |
| End-to-end tool validation | moto server, real AWS CLI, real backend, browser | The seed scripts, evaluator and UI work together | Detection accuracy |
| **Real AWS scan** | A real account | Behaviour against the real service | Accuracy, unless ground truth is known |
| **Accuracy evaluation** (§5) | Dedicated sandbox with known resources | Precision, recall, false positives and negatives, real scan time | Accuracy on accounts unlike the test environment |

## 2. Automated Test Results (actual)

Environment: Windows 11, Python 3.13.13, pytest 9.2.0, moto 5.2.5, boto3 1.43.123, FastAPI 0.162.0, SQLAlchemy 2.1.6. Run on 2026-11-04 and rerun with the same result on 2026-11-25.

| Suite | File | Tests |
|---|---|---|
| Checks (first 14) | `tests/unit/test_checks.py` | 50 |
| Checks (remaining 16) | `tests/unit/test_checks_phase4.py` | 58 |
| Compliance coverage and severity rules | `tests/unit/test_compliance_risk.py` | 15 |
| Engine, catalogue, scoring, read-only guard | `tests/unit/test_engine.py` | 21 |
| Evaluation tooling | `tests/unit/test_evaluation.py` | 33 |
| Integration (moto) | `tests/integration/test_scan_moto.py` | 3 |
| API | `tests/api/test_api.py` | 12 |
| Reports, risk acceptance, error causes, host validation | `tests/api/test_reports_and_risk.py` | 30 |
| **Total** | | **222 passed, 0 failed** |

### Static and dependency analysis

| Tool | Result |
|---|---|
| bandit 1.x on `backend/cloudsentry` (2,724 lines) | 0 high, 0 medium, 3 low. All three are B105 false positives on comparison literals (`'PASS'`, `'True'`, `'1'`). |
| pip-audit 2.10.1 | No known vulnerabilities in installed Python dependencies |
| `npm audit --omit=dev` | 0 vulnerabilities in production dependencies |
| `npm audit` (all) | 0 vulnerabilities (rerun 2026-11-25). On 2026-11-04 there were 6 moderate advisories in ESLint's dependency tree with no fix available; they have since been resolved upstream. |
| ESLint | No errors |
| Secret scan | gitleaks was not available. A regular-expression scan for AWS access key IDs, Google API keys and the previously exposed values found none in the source, excluding `node_modules` and the virtual environment. **Rerun with gitleaks before publishing the repository.** |

## 3. Real AWS Scan (actual)

The project owner scanned a real AWS account from the dashboard on 2026-11-04. The account and organization identifiers are omitted here. This is the only real-AWS evidence so far.

| Measure | Scan 1 | Scan 2 (see note) |
|---|---|---|
| Region | ap-southeast-1 | ap-southeast-1 |
| Identity | An IAM user, through a local profile | Same |
| Status | `partial` | `partial` |
| Duration | 9.6 s | 6.7 s |
| PASS / FAIL / ERROR / N/A | 8 / 5 / 14 / 7 | 8 / 5 / 14 / 7 |
| Failed API calls | 9 | (not separately reviewed) |

*Note on scan 2.* This scan was not requested by the project owner. An API request from the Phase 7 test tooling reached the owner's running backend on port 8000 by mistake, because the test backend had failed to start on that port. It made only read-only calls and changed nothing in AWS. Its results are in the owner's local database. The tooling was then moved to a separate port with a check that it is talking to the emulator. The matching counts are a weak indication of repeatability only, as most checks were blocked.

**Findings:**

1. **The live connection works.** Identity verification, IAM collection (including the credential report) and S3 bucket listing succeeded on real AWS. The account had no S3 buckets, so per-bucket collection is still untested on real AWS.
2. **`ERROR` handling worked as designed on real AWS.** Fourteen check results that could not be evaluated were reported as `ERROR`, not `PASS` (FR-08).
3. **All nine failed calls were explicitly denied by an AWS Organizations service control policy (SCP):** `s3control:GetPublicAccessBlock`, `cloudtrail:DescribeTrails`, six EC2 calls and `rds:DescribeDBInstances`. No IAM permission can override this. As a result, **EC2, VPC, RDS and CloudTrail collection remains untested on real AWS, and `SecurityAudit` sufficiency remains unconfirmed.**
4. **A defect was found and fixed.** The interface blamed a missing read permission for every denial, which was the wrong advice here. The cause classification in `07-phase5-risk-and-remediation.md` §7 was added as a result.
5. **The score can be misleading.** The score of 62.5 covered IAM only. The interface and report now state when a score covers only part of the account.
6. **The results have not been confirmed against the AWS console.** They include a failed root MFA check (`CS-IAM-002`), no password policy (`CS-IAM-004`, `CS-IAM-005`) and policies attached directly to two users (`CS-IAM-010`). Until confirmed, they are not evidence of accuracy. If real, they should be fixed.

**Consequence for the evaluation.** This account cannot host the accuracy evaluation unless the SCP is changed, because the same policy would block seeding and scanning EC2, VPC, RDS and CloudTrail resources.

## 4. End-to-End Tool Validation on the Emulator (actual)

The full procedure in §5 was run against a local moto server on 2026-11-04, with every seed tier:

| Step | Result |
|---|---|
| `seed.sh` with the real AWS CLI and all tiers | Completed |
| Register and scan through the API | Completed as `partial`, 65 s. One `s3control` call could not connect because the emulator cannot resolve its account-prefixed hostname, and it was correctly reported as `ERROR`. Most of the 65 s was connection retries for that one call. |
| Evaluator | 56 expectations scored. Output in `results/emulator-tool-validation.md`. |
| Report reconciliation | All failed results in the database appear in the report, and the counts agree |
| Dashboard, Scan errors tab and report | Displayed correctly in the browser |
| `teardown.sh` run twice | All resources removed, the second run exited cleanly, and a follow-up listing found nothing left |

**This validates the tooling only.** The evaluator reported 100% on the emulator, but that **must not be cited as detection accuracy**: the emulator is not AWS, and the ground truth and the rules share one author. The output file is labelled accordingly.

Three defects in the seed scripts were found this way and fixed. Windows `aws.exe` output contained carriage returns that corrupted captured IDs, Git Bash rewrote arguments beginning with `/`, and bucket creation needed separate handling for `us-east-1`.

## 5. Accuracy Evaluation Procedure (to be run by the project owner)

**Environment.** A dedicated AWS account with no real data and **no SCP blocking EC2, RDS, CloudTrail or S3**, with a billing alarm. Windows commands are shown; run the `.sh` scripts from Git Bash.

| Tier | Creates | Cost |
|---|---|---|
| `base` | Buckets, security groups, VPCs, NACLs, flow log, IAM identities (denied everything), weak password policy | Free or negligible |
| `--public` | Two **empty** public buckets. Refuses to run if account-level Block Public Access is on, and never changes that setting. | Free or negligible |
| `--trail` | One logging trail and one stopped trail | S3 storage only, usually cents |
| `--compute` | Two `t3.micro` EC2 and two `db.t3.micro` RDS instances, not reachable from the internet | **Billed by the hour until teardown** |

**Steps:**

1. Record the ground truth before scanning. `scripts/sandbox/ground_truth.yaml` is already written and should not be edited after seeing results unless the correction is documented.
2. Seed with the administrator profile:
   ```bash
   bash scripts/sandbox/seed.sh <ACCOUNT_ID> cloudsentry-admin ap-southeast-1 --public --trail --compute
   ```
3. Restart the backend, so it runs the latest code, and start the frontend. Register the account using the **read-only** profile.
4. Run **five scans** through the dashboard or API, and note the scan IDs.
5. Score the last scan:
   ```bash
   .venv\Scripts\python.exe -m cloudsentry.evaluation accuracy --scan-id <ID> --environment aws --tiers base,public,trail,compute --out ..\docs\results\aws-accuracy.md
   ```
6. Record timing, repeating with a two-region scan for comparison:
   ```bash
   .venv\Scripts\python.exe -m cloudsentry.evaluation timing --account-id <ID> --out ..\docs\results\aws-timing.md
   ```
7. Run Prowler in its own virtual environment, using the same read-only profile, and compare. Check `prowler aws --help` for the options in your installed version.
   ```bash
   prowler aws --profile cloudsentry-sandbox --region ap-southeast-1 --output-formats csv --output-directory ..\prowler\prowler-output
   ```
   ```bash
   .venv\Scripts\python.exe -m cloudsentry.evaluation prowler --scan-id <ID> --environment aws --prowler-csv <PATH_TO_CSV> --out ..\docs\results\aws-prowler.md
   ```
8. Run a sample of the remediation commands in the sandbox, rescan, and confirm that the findings clear. This tests FR-13 and uses the administrator profile, not CloudSentry.
9. Confirm the "Confirm by hand" checks listed in the accuracy output against the AWS console.
10. Review framework mappings using `results/mapping-review.csv`, ideally with a second reviewer such as the supervisor. Mapping accuracy = rows marked correct ÷ rows reviewed.
11. **Tear down straight away:**
    ```bash
    bash scripts/sandbox/teardown.sh <ACCOUNT_ID> cloudsentry-admin ap-southeast-1
    ```
12. Copy the measured values into `10-final-evaluation.md` §4. Investigate every FP, FN and unevaluated result and report it, including any that remain unexplained.

### Metrics

| Metric | Definition | Tool output |
|---|---|---|
| True positive (TP) | Expected FAIL, reported FAIL | accuracy |
| False negative (FN) | Expected FAIL, reported PASS or not reported | accuracy |
| False positive (FP) | Expected PASS, reported FAIL | accuracy |
| True negative (TN) | Expected PASS, reported PASS | accuracy |
| Unevaluated | `ERROR`, or expected PASS and not reported. Excluded from precision and recall and shown separately. | accuracy |
| Precision, recall | TP ÷ (TP + FP); TP ÷ (TP + FN) | accuracy |
| Scan execution time | Median wall-clock over at least 5 runs, by region count | timing |
| Mapping accuracy | Correct mappings ÷ mappings reviewed (104 rows) | mapping-sheet, then manual review |
| Report correctness | Findings and counts reconcile between database and report | accuracy |
| Prowler agreement | Check-level agreement among comparable checks | prowler |

### Coverage of the ground truth

The 56 expectations cover every check that can be seeded. Limits, which must be stated when reporting results:

- **No FAIL case can be seeded** for `CS-IAM-007` and `CS-IAM-009`, because they need credentials more than 45 or 90 days old. Their FAIL logic is covered by unit tests only.
- **Account-state checks** (`CS-IAM-001`, `-002`, `-003`, `CS-S3-001`, `CS-EBS-001`) are confirmed by hand against the console. Changing them automatically would alter account-wide settings or need root access.
- **`CS-LOG-001` FAIL** is scored only by hand, in a scan without `--trail`.
- **The test set is small and author-defined.** It tests known configurations, so recall here is not a claim about unseen misconfigurations.

## 6. Security Testing of CloudSentry

| Control | Test | Result |
|---|---|---|
| Read-only guard (SR-01) | Attempt `DeleteBucket` through a guarded session | Blocked before sending |
| Operation classification | Mutating and read operations | Correctly classified |
| No credential input (SR-02) | Submit a secret key in the request body | Rejected (422) |
| Wrong-account protection | Profile re-pointed to another account | Scan fails rather than storing mixed results |
| Input validation (SR-07) | Unknown profile, region, filter values | Rejected (422) |
| Output safety (SR-08) | Script tag in stored error text | Escaped in the report |
| Local exposure (SR-05) | Foreign `Host` header; foreign CORS origin | Rejected |
| Report headers | CSP and `nosniff` | Present |

Not performed: independent penetration testing of CloudSentry.

## 7. Verification Against Objectives

| Objective | Status |
|---|---|
| O1 Detection | Implemented and integrated. Verified on the emulator. Real-AWS verification is partial: IAM and bucket listing only. **Accuracy not yet measured.** |
| O2 Compliance | Implemented and tested. CIS numbers cross-checked against two secondary sources. **Mapping accuracy review not yet done.** |
| O3 SME usability | Implemented. **Usability not yet measured.** |
