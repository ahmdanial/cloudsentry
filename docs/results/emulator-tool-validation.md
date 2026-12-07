# CloudSentry accuracy evaluation: scan 1

> **TOOL VALIDATION ONLY. This scan ran against an emulator, not AWS. These figures test the evaluation tooling and must not be cited as detection accuracy.**

- Environment: emulator
- Scan status: partial
- Scan finished (UTC): 2026-11-04T08:16:59.971531
- Regions: ap-southeast-1
- Engine / catalogue: 0.1.0 / 0.2.0
- Scan duration: 64721 ms
- Seed tiers: base, compute, public, trail

## Overall

| TP | FN | FP | TN | Unevaluated | Precision | Recall | Accuracy | FP rate | FN rate | Evaluated |
|---|---|---|---|---|---|---|---|---|---|---|
| 25 | 0 | 0 | 31 | 0 | 100.0% | 100.0% | 100.0% | 0.0% | 0.0% | 100.0% |

## Per check

| Check | TP | FN | FP | TN | Unevaluated |
|---|---|---|---|---|---|
| CS-IAM-004 | 1 | 0 | 0 | 0 | 0 |
| CS-IAM-005 | 1 | 0 | 0 | 0 | 0 |
| CS-IAM-006 | 1 | 0 | 0 | 0 | 0 |
| CS-IAM-007 | 0 | 0 | 0 | 1 | 0 |
| CS-IAM-008 | 1 | 0 | 0 | 1 | 0 |
| CS-IAM-009 | 0 | 0 | 0 | 1 | 0 |
| CS-IAM-010 | 1 | 0 | 0 | 1 | 0 |
| CS-IAM-011 | 1 | 0 | 0 | 1 | 0 |
| CS-LOG-001 | 0 | 0 | 0 | 1 | 0 |
| CS-LOG-002 | 1 | 0 | 0 | 1 | 0 |
| CS-NET-001 | 2 | 0 | 0 | 3 | 0 |
| CS-NET-002 | 1 | 0 | 0 | 2 | 0 |
| CS-NET-003 | 1 | 0 | 0 | 2 | 0 |
| CS-NET-004 | 1 | 0 | 0 | 0 | 0 |
| CS-NET-005 | 1 | 0 | 0 | 2 | 0 |
| CS-NET-006 | 2 | 0 | 0 | 2 | 0 |
| CS-NET-007 | 1 | 0 | 0 | 1 | 0 |
| CS-NET-008 | 1 | 0 | 0 | 1 | 0 |
| CS-RDS-001 | 1 | 0 | 0 | 1 | 0 |
| CS-RDS-002 | 1 | 0 | 0 | 1 | 0 |
| CS-S3-002 | 2 | 0 | 0 | 1 | 0 |
| CS-S3-003 | 1 | 0 | 0 | 3 | 0 |
| CS-S3-004 | 1 | 0 | 0 | 3 | 0 |
| CS-S3-005 | 1 | 0 | 0 | 1 | 0 |
| CS-S3-007 | 1 | 0 | 0 | 1 | 0 |

## Results to investigate

None.

## Report correctness

Every failed result in the database appears in the report, and the counts agree.

## Coverage of this evaluation

- Checks with no expected-FAIL case in these tiers: CS-EBS-001, CS-IAM-001, CS-IAM-002, CS-IAM-003, CS-IAM-007, CS-IAM-009, CS-LOG-001, CS-S3-001
- Checks with no expected-PASS case in these tiers: CS-EBS-001, CS-IAM-001, CS-IAM-002, CS-IAM-003, CS-IAM-004, CS-IAM-005, CS-IAM-006, CS-NET-004, CS-S3-001

## Confirm by hand

These depend on the account's existing state. Compare the CloudSentry result with the AWS console and record the outcome.

| Check | Where to look | Confirmed (Y/N) |
|---|---|---|
| CS-IAM-001 | IAM dashboard: root user access keys |  |
| CS-IAM-002 | IAM dashboard: root user MFA |  |
| CS-IAM-003 | IAM credential report: root last used |  |
| CS-S3-001 | S3 console: Block Public Access settings for this account |  |
| CS-EBS-001 | EC2 console: Settings, EBS encryption |  |
| CS-LOG-001 | CloudTrail console: trails, when --trail was not used |  |
