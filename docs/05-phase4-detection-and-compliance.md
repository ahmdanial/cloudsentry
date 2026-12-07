# CloudSentry — Phase 4: Misconfiguration Detection and Compliance Mapping

**Document status:** v0.1 — Phase 4 deliverable
**Code:** `backend/cloudsentry/checks/`, `backend/cloudsentry/compliance.py`, `backend/cloudsentry/catalogue/`
**Date of test results:** 2026-11-03

## 1. Technical Approach

Phase 4 completes the 30 first-version checks defined in `02-check-catalogue.md` and adds framework coverage on top of them. Two design principles from Phase 2 carry over unchanged:

1. **Detection rules are pure functions over the snapshot.** A check never calls AWS. It reads datasets that the Phase 3 collectors produced and yields `PASS`, `FAIL` or `ERROR` findings, each with evidence that records the exact values the decision was based on. A check whose input could not be collected yields `ERROR` and never `PASS` (FR-08).
2. **Traceability is enforced in code, not by convention.** Every check is registered with `@check("CS-XXX-NNN")` and must have a matching catalogue entry in `checks.yaml`. Every framework mapping must name a control listed in `frameworks.yaml`. The engine refuses to start if either condition fails (`engine.validate_registry`, `catalogue.parse_catalogue`).

Compliance coverage is derived, not stored: for one scan, each control's status is computed from the statuses of the checks mapped to it.

## 2. Components

| Module | Purpose |
|---|---|
| `checks/iam.py` | CS-IAM-001 to CS-IAM-011: root user, password policy, MFA, credential age and use, direct user policies, `*:*` customer-managed policies |
| `checks/s3.py` | CS-S3-001 to CS-S3-005 and CS-S3-007: Block Public Access (account and bucket), public ACLs, public policies, HTTPS enforcement, versioning |
| `checks/storage.py` | CS-EBS-001, CS-RDS-001, CS-RDS-002 |
| `checks/network.py` | CS-NET-001 to CS-NET-008: security group exposure (admin, database and all ports, IPv4 and IPv6), default security group, NACL exposure with rule-order evaluation, IMDSv2, VPC flow logs |
| `checks/audit_logging.py` | CS-LOG-001, CS-LOG-002: active multi-region CloudTrail, log file validation |
| `catalogue/checks.yaml` | Metadata for each check: title, severity, rationale, remediation, references, framework mappings |
| `catalogue/frameworks.yaml` | Allowed control IDs and titles for CIS AWS Foundations v3.0.0, NIST CSF 2.0 and ISO/IEC 27001:2022 Annex A |
| `compliance.py` | Per-framework, per-control coverage for one scan, always returned with the non-certification disclaimer |
| `risk.py` | Context rules R1–R3 that adjust the severity of S3 findings using other results from the same scan (§5) |
| `GET /api/scans/{id}/compliance` | Serves coverage to the dashboard |

### 2.1 Checks completed in Phase 4

| Area | Checks added | Detection rule (summary; full rule in `02-check-catalogue.md`) |
|---|---|---|
| IAM | CS-IAM-003 | Root password or access key used within 90 days (credential report) |
| | CS-IAM-004, CS-IAM-005 | Password policy absent, minimum length < 14, or reuse prevention < 24 |
| | CS-IAM-007 | Active password or key unused for more than 45 days. A credential that was never used is judged from its creation time. |
| | CS-IAM-008, CS-IAM-009 | More than one active key; active key not rotated for more than 90 days |
| | CS-IAM-010 | User has attached or inline policies |
| | CS-IAM-011 | Attached customer-managed policy with `Allow` + `Action "*"` + `Resource "*"` |
| Storage | CS-S3-007 | Bucket versioning not `Enabled` (`Suspended` or never enabled) |
| | CS-RDS-001, CS-RDS-002 | DB instance `PubliclyAccessible`; `StorageEncrypted` false |
| Network | CS-NET-003 | NACL ingress lets any IPv4/IPv6 address reach port 22 or 3389. Rules are evaluated in rule-number order with first match winning, so an earlier `deny` correctly overrides a later `allow`. |
| | CS-NET-007 | Instance not terminated and IMDS enabled without `HttpTokens=required`. Missing metadata options are not assumed safe. |
| | CS-NET-008 | VPC with no flow log in `ACTIVE` status |
| Logging | CS-LOG-001 | No multi-region trail that is currently logging. If the only multi-region trail's status cannot be read, the result is `ERROR`, not `FAIL`. |
| | CS-LOG-002 | Trail with log file validation disabled |

## 3. Compliance Mapping Model

Each check maps to one or more controls. CIS mappings are typed `direct` (the check implements the CIS audit procedure) or the check is marked `EXT` (a CloudSentry extension with no CIS equivalent). NIST CSF and ISO/IEC 27001 mappings are always *supporting*: the check provides technical evidence relevant to the control but cannot satisfy it alone.

**Check status for one scan** is the worst of its per-resource results: `FAIL` > `ERROR` > `PASS` > `NOT_APPLICABLE`.

**Control status** follows the worst mapped check that ran:

| Control status | Condition |
|---|---|
| Failed | At least one mapped check is `FAIL` |
| Incomplete | No `FAIL`, at least one `ERROR` |
| Passed | No `FAIL` or `ERROR`, at least one `PASS` |
| Not applicable | All mapped checks found no in-scope resources |
| Not assessed | No CloudSentry check maps to the control |

Every control in `frameworks.yaml` appears in the output, including unmapped controls, which show as **Not assessed**. A framework's summary therefore never suggests broader coverage than the tool provides.

Coverage of the listed controls in the current catalogue (from the measured scan in §6.3):

| Framework | Controls listed | Mapped to ≥ 1 check | Not assessed |
|---|---|---|---|
| CIS AWS Foundations v3.0.0 | 37 | 24 | 13 |
| NIST CSF 2.0 (selected subcategories) | 12 | 11 | 1 |
| ISO/IEC 27001:2022 Annex A (selected controls) | 15 | 14 | 1 |

The NIST and ISO lists contain only controls with a technical, AWS-configuration aspect. They are not the full frameworks (NIST CSF 2.0 has 106 subcategories; ISO/IEC 27001:2022 Annex A has 93 controls), and the report must not present them as such.

### 3.1 Distinguishing mapping from certification

The API, dashboard and report all carry the disclaimer from `compliance.DISCLAIMER`: mappings show how the assessed configuration lines up with selected controls and are **not a certification, audit opinion or formal assessment**. A "Passed" control means only that CloudSentry's technical checks for that control found no failure. Most ISO/IEC 27001 and NIST CSF controls also have organisational and procedural requirements that no configuration scan can evaluate.

## 4. Deviations from the Earlier Design

| Item | Phase 4 state | Reason |
|---|---|---|
| `check_definition` and `control_mapping` tables (Phase 2 §5) | **Not created.** The YAML catalogue stays the single source of truth. | Each `scan` row stores `catalogue_version` and `engine_version`, so every stored result traces to an exact catalogue revision. Copying the catalogue into tables would create a second copy that could drift. **Constraint:** `checks.yaml`'s `version` must be increased whenever a mapping or severity changes. |
| CS-LOG-002 scope (`02-check-catalogue.md` lists "R") | Global | Trails are deduplicated across regions during collection, so a regional scope would report each trail once per scanned region. The catalogue table will be corrected. |
| CS-S3-006 (MFA Delete), CS-S3-008, CS-IAM-012–014, CS-LOG-003 | Not implemented | Marked ○ (planned) in the catalogue. They are not part of the 30 first-version checks and are not claimed as operational. |

## 5. Contextual Severity (implemented here, evaluated in Phase 5)

Catalogue severities describe a weakness in isolation. `risk.apply_context` adjusts three S3 cases and records `severity_reason` on every adjusted result, so the final severity stays traceable:

| Rule | Condition | Result |
|---|---|---|
| R1 | CS-S3-003 public ACL while `IgnorePublicAcls` is in force (account or bucket level) | Low |
| R2 | CS-S3-004 public policy while `RestrictPublicBuckets` is in force | Low |
| R3 | CS-S3-002 bucket BPA off on a bucket that R1/R2 did not neutralise (still effectively public) | Critical |

If a Block Public Access flag could not be read, the evidence value is `None` and no downgrade is applied. An uncertain state is never treated as safe.

## 6. Testing (actual results)

Environment: Windows 11, Python 3.13.13 virtual environment, moto 5.x, pytest 9.x. All tests run against moto with dummy credentials (`tests/conftest.py`) and cannot reach a real AWS account.

### 6.1 Test suites

| Suite | File | Tests | Result |
|---|---|---|---|
| Phase 3 checks | `tests/unit/test_checks.py` | 50 | Pass |
| **Phase 4 checks** (new) | `tests/unit/test_checks_phase4.py` | 58 | Pass |
| **Compliance coverage and severity rules** (new) | `tests/unit/test_compliance_risk.py` | 15 | Pass |
| Engine, catalogue validation, scoring, read-only guard | `tests/unit/test_engine.py` | 21 | Pass |
| Integration (moto), including **new Phase 4 seeded scenario** | `tests/integration/test_scan_moto.py` | 3 | Pass |
| API, including **new compliance and summary endpoint tests** | `tests/api/test_api.py` | 12 | Pass |
| **Total** | | **159** | **159 passed** (Phase 3: 82) |

The Phase 4 check tests cover, among other things: the boundary values of the age thresholds (45 days for CS-IAM-007, 90 days for CS-IAM-003 and CS-IAM-009) using a fixed reference time; never-used credentials; NACL rule ordering (an earlier deny for one port or all ports); UDP rules and egress rules (must not match); IPv6 `::/0`; stopped vs terminated instances; missing metadata options; `FAILED` flow logs and subnet-only flow logs; unreadable trail status with and without a second readable trail; single-statement IAM policy documents; service-level wildcards such as `s3:*` (must not count as `*:*`); and propagation of `DatasetUnavailable` so a missing credential report becomes `ERROR`.

### 6.2 Defect found and fixed

Running `tests/unit/test_checks.py` **on its own** failed all 50 Phase 3 check tests with `KeyError`. `rules.registered_checks()` returned a copy of the registry, and the registry was filled only as a side effect of importing `cloudsentry.engine`. The full suite passed only because the API tests happened to import the engine first. `registered_checks()` now imports `cloudsentry.checks` itself, so the registry is complete whatever the import order. This did not affect scans (the engine always imported the checks), but it made the test results depend on collection order.

### 6.3 Seeded moto scan

One scan of the combined Phase 3 and Phase 4 seeded environment (1 region, `us-east-1`). The environment includes: a weak password policy; a user with a directly attached `*:*` policy alongside a group-only user with a scoped policy; a user with two access keys; versioned and unversioned buckets; public/unencrypted and private/encrypted RDS instances; IMDSv1 and IMDSv2 instances; a VPC with and without flow logs; a single-region trail without log file validation; and the Phase 3 S3, security group and IAM resources.

| Measure | Value |
|---|---|
| Checks that produced at least one result | 30 of 30 |
| Results | 73 (39 PASS, 33 FAIL, 1 NOT_APPLICABLE, 0 ERROR) |
| Collection errors | 0 |
| Seeded secure/misconfigured pairs classified as expected | All asserted pairs (see `test_scan_detects_seeded_phase4_misconfigurations`) |
| Severity adjustments | 1 (R3: CS-S3-002 on the public-ACL bucket → Critical) |
| Scan duration, 5 runs (ms) | 1097, 570, 545, 568, 563 (median 568; the first run includes import and warm-up) |
| CIS control coverage for this scan | 19 Failed, 4 Passed, 1 Not applicable, 13 Not assessed |

### 6.4 Static analysis and dependencies

| Tool | Result |
|---|---|
| `bandit -r cloudsentry` (2,205 lines) | 0 high, 0 medium, 3 low. All three are B105 "possible hardcoded password" false positives on comparison literals (`'PASS'`, `'True'`, `'1'`), not credentials. |
| `pip-audit` | No known vulnerabilities in installed dependencies. (The local `cloudsentry` package itself is not on PyPI and is skipped.) |

### 6.5 Limits of these results

- moto is an emulator. These results show that the detection rules behave as specified and that the collectors parse the response shapes moto produces. They are **not** evidence of detection accuracy, false-positive/false-negative rates or scan time against real AWS. Those are measured in Phase 7 against the controlled test environment.
- Several checks cannot be meaningfully exercised in moto: the root user's MFA, access keys and recent use (CS-IAM-001–003); age thresholds that depend on real credential dates (CS-IAM-007, CS-IAM-009); and the live CloudTrail logging status. These rely on the unit tests in §6.1 and must be confirmed in Phase 7.
- The assumption that `SecurityAudit` + `ViewOnlyAccess` cover every API the collectors call has **still not been tested** against a real account.

## 7. Security Considerations

| Issue | Mitigation |
|---|---|
| A check silently passing when data is missing | Unavailable datasets raise `DatasetUnavailable`, which becomes `ERROR`. Tested for the credential report (four checks), user policies, policy documents, bucket versioning and trail status. |
| Compliance figures read as certification | Disclaimer in every coverage response (tested). Unmapped controls are shown as "Not assessed", never "Passed" (tested). |
| Untraceable findings | Registry/catalogue/framework validation at start-up. Every result stores evidence. Every scan stores the catalogue version. |
| Evidence exposing sensitive data | Evidence records configuration values only: flags, rule ranges, dates, policy names. Policy documents are evaluated in memory and only a boolean (`allows_full_admin`) is stored. |
| Over-reliance on severity downgrades | R1/R2 downgrade only when the neutralising flag is confirmed in force. An unknown state is never downgraded. |

## 8. Verification Against Objectives

| Objective | Phase 4 contribution |
|---|---|
| O1 Automated detection | All 30 first-version checks are implemented, each with PASS and FAIL tests, and all 30 produce results in an end-to-end scan. |
| O2 Compliance assessment | Per-control coverage for CIS AWS Foundations v3.0.0, NIST CSF 2.0 and ISO/IEC 27001:2022, with traceable mappings and an explicit non-certification disclaimer. |
| O3 SME usability | The `/compliance` and `/summary` endpoints provide data for the dashboard views built in Phase 6. |

## 9. Open Items

1. **CIS numbering verification.** The CIS numbers in `frameworks.yaml` were checked against the AWS Security Hub CSPM mapping table. Three numbers that CloudSentry maps are not in that table and are marked `UNVERIFIED`: **1.7** (CS-IAM-003), **1.13** (CS-IAM-008) and **1.16** (CS-IAM-011). They must be confirmed against the official CIS AWS Foundations Benchmark v3.0.0 PDF before the final report cites them.
2. **First real scan.** Run one scan against the sandbox account with the read-only role and record any `AccessDenied` errors. This is still outstanding from Phase 3.
3. ~~Correct the CS-LOG-002 scope in `02-check-catalogue.md`~~ (done: now G).
