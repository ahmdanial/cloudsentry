# CloudSentry — Phase 3: Cloud Integration and Automated Scanning Engine

**Document status:** v0.1 — Phase 3 deliverable
**Code:** `backend/` (setup and usage in `backend/README.md`)

## 1. Technical Approach

Phase 3 implements the pipeline designed in Phase 2: **verify identity → collect → evaluate → persist**. Collectors call only read-only AWS APIs and write datasets into a `Snapshot`. Checks are pure functions over that snapshot. A FastAPI service starts scans in the background and serves results.

## 2. Components Implemented

| Module | Purpose |
|---|---|
| `aws/session.py` | Creates a boto3 session from a named profile and installs a `before-call` hook that **blocks any API operation not starting with `Describe`/`Get`/`List`** (only `GenerateCredentialReport` is allowed as an exception). Verifies identity with `sts:GetCallerIdentity`. Adaptive retries and timeouts. |
| `snapshot.py` | `Snapshot` container keyed by (dataset, region). Failed collections are stored as `CollectionError`; reading one raises `DatasetUnavailable`, which the engine turns into an `ERROR` result. |
| `collectors/base.py` | `CollectorContext.call/paginate` catch `ClientError`/`BotoCoreError`, record them on the snapshot, and map expected "not configured" codes (e.g. `NoSuchBucketPolicy`) to explicit values. |
| `collectors/iam.py` | Account summary, password policy, credential report (generated and polled, then parsed with only the needed columns), users with attached/inline policies, attached customer-managed policy documents. |
| `collectors/s3.py` | Account Block Public Access (BPA); per bucket: home region, BPA, ACL grants, policy status, policy, versioning, logging. Each bucket is queried in its own region. |
| `collectors/ec2.py` | Security groups, network ACLs, instance metadata options, VPCs, flow logs, EBS default encryption, all per region. |
| `collectors/rds.py`, `collectors/cloudtrail.py` | RDS instances per region; CloudTrail trails (deduplicated across regions) with logging status read from each trail's home region. |
| `rules.py` | `@check(id)` registry, `Finding` and `Status` types. |
| `catalogue/` | `checks.yaml` (metadata, severity, remediation, mappings) and `frameworks.yaml` (allowed control IDs and titles), validated at load time. |
| `engine.py` | Runs each catalogued check per region (or once if global). Refuses to run if the registry and catalogue disagree. Converts missing data and check exceptions to `ERROR`, and empty output to `NOT_APPLICABLE`. Attaches severity to `FAIL` results only. |
| `scoring.py` | Posture score as defined in Phase 2 §4. |
| `scanner.py` | `run_scan` (pure pipeline) and `ScanService` (database-backed: progress updates, account-ID match check, result/error persistence, `partial`/`failed` status, recovery of scans interrupted by a restart). |
| `db/` | SQLAlchemy models for `aws_account`, `scan`, `check_result`, `scan_error`. SQLite foreign keys enforced. |
| `api/` | REST API with strict Pydantic validation (`extra="forbid"` rejects unexpected fields such as access keys). Profiles and regions are validated against the locally available lists. CORS is restricted to the frontend origin. |

### Checks implemented in Phase 3 (14 of 30 planned for the first version)

| Area | Checks |
|---|---|
| IAM | CS-IAM-001, CS-IAM-002, CS-IAM-006 |
| Storage | CS-S3-001, CS-S3-002, CS-S3-003, CS-S3-004, CS-S3-005, CS-EBS-001 |
| Network | CS-NET-001, CS-NET-002, CS-NET-004, CS-NET-005, CS-NET-006 |

Collectors for the remaining first-version checks (IAM-003/004/005/007–011, S3-007, RDS-001/002, NET-003/007/008, LOG-001/002) are already in place. The checks themselves are Phase 4 work.

## 3. Deviations from the Phase 2 Design (deliberate, documented)

| Design item | Phase 3 state | Reason / plan |
|---|---|---|
| `check_definition` and `control_mapping` tables | Not yet created; metadata served from the catalogue via `GET /api/checks` | Added in Phase 4 together with framework coverage |
| `scan_error.affected_checks` column | Dropped | Each `ERROR` result's evidence already records `api_call` and `error_code`, which links it to the failing call |
| `scan.progress`, `scan.progress_message`, `scan.created_at` | Added | Needed by the dashboard progress display |
| Alembic migrations | Not yet; `create_all` at start-up | Introduced before the schema stabilises in Phase 6 |
| `GET /api/regions` | Added | Lets the frontend build its region selector |
| Severity escalation | Not yet | Phase 5 |

## 4. Security Issues Identified and Mitigations

| Issue | Mitigation implemented |
|---|---|
| Profile accidentally has write permissions | Code-level read-only guard (`before-call` hook). Unit test confirms `DeleteBucket` is blocked before any request is sent. |
| Profile re-pointed to a different account after registration | Scan aborts with `failed` if `GetCallerIdentity` returns a different account ID from the one stored |
| Credentials leaking through the API | No endpoint accepts credentials. Unknown fields are rejected (tested). Only profile names are stored. |
| Missing permissions silently producing PASS | API errors become `ERROR` results with the failing API call as evidence. Scans with errors finish as `partial`. |
| Over-collection of sensitive data | Credential report reduced to the needed columns. Instances reduced to ID, state and metadata options. No object contents are read. |
| Botocore debug logs exposing signing details | `botocore` logger is set to WARNING in the entry point |
| API reachable from the network or other websites | Bound to `127.0.0.1`; CORS allow-list (tested) |
| Dependency vulnerabilities | `pip-audit`: no known vulnerabilities in the installed dependencies at the time of testing |
| Static analysis | `bandit`: 0 medium/high issues; 2 low findings (B105 "hardcoded password") are false positives: the strings `'PASS'` (status enum) and `password_enabled` (credential report field name) |

Residual risks:
- The local SQLite database contains findings that describe weaknesses in the account. It lives in the user's home directory; disk encryption is the user's responsibility. This is noted in the user guide.
- A malicious resource name could carry script content. React escapes output by default; report templates must use autoescaping (Phase 6).

## 5. Testing (actual results)

Environment: Windows 11, Python 3.13 virtual environment, moto 5.x, run on 2026-11-03.

| Suite | Tests | Result |
|---|---|---|
| Unit: checks (PASS/FAIL/edge cases per check, including port ranges, protocol `-1`/`6`, IPv6, ACL `AuthenticatedUsers`, case-insensitive `aws:SecureTransport`, AccessDenied → ERROR) | 50 | Pass |
| Unit: engine, catalogue validation, scoring, read-only guard | 21 | Pass |
| Integration: full `run_scan` against moto with seeded secure and misconfigured S3 buckets, security groups and an IAM console user without MFA | 2 | Pass |
| API: validation, credential rejection, region/profile validation, full scan flow, filters, CORS | 9 | Pass |
| **Total** | **82** | **82 passed** |

One moto-backed scan of the seeded environment (1 region) took about 1.5 s and produced 26 results (17 PASS, 9 FAIL) with no collection errors.

**Limits of these results.** moto is an emulator. These tests show that the collectors parse AWS response shapes correctly and that the pipeline is wired correctly. They do **not** show detection accuracy, scan time or permission sufficiency against real AWS. Those are measured in Phase 7 against the controlled test environment. In particular, the assumption that `SecurityAudit` + `ViewOnlyAccess` cover every API used has **not yet been tested** against a real account.

## 6. Verification Against Objectives

| Objective | Phase 3 contribution |
|---|---|
| O1 Automated detection | A working automated pipeline from AWS collection to stored findings. 14 checks are implemented and tested, and collectors are ready for the remaining first-version checks. |
| O2 Compliance assessment | Every implemented check carries validated CIS / NIST CSF 2.0 / ISO 27001:2022 mappings. Coverage calculations come in Phase 4. |
| O3 SME usability | The API supports the dashboard flow: choose a profile, start a scan, poll progress, filter findings. The UI rewiring is Phase 6. |

## 7. Next Steps (Phase 4)

1. Run a first scan against the real sandbox account with the read-only role and document any `AccessDenied` errors.
2. Implement the remaining 16 first-version checks with unit tests.
3. Verify CIS control numbers against the official benchmark, then add `check_definition` / `control_mapping` tables and per-framework coverage (`GET /api/scans/{id}/compliance`).
