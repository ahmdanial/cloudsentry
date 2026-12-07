# CloudSentry — Phase 5: Risk Assessment and Remediation Recommendations

**Document status:** v1.0
**Code:** `backend/cloudsentry/risk.py`, `scoring.py`, `summary.py`, `catalogue/checks.yaml`
**Tests:** `tests/unit/test_compliance_risk.py`, `tests/api/test_reports_and_risk.py`

## 1. Technical Approach

Risk assessment in CloudSentry has four parts, each designed to remain traceable to a documented rule:

1. **Base severity.** Each check has one severity in the catalogue, assigned using the rubric in `02-check-catalogue.md` §2 (exposure, impact, exploitability).
2. **Contextual adjustment.** Three documented rules adjust the severity of an S3 finding using other results from the same scan.
3. **Posture score.** A severity-weighted indicator for tracking one account over time.
4. **Risk acceptance.** A recorded business decision that affects an adjusted score but never a compliance status.

Remediation is advisory by design. CloudSentry contains no code path that changes an AWS resource, and a botocore hook rejects any non-read-only API operation (SR-01, SR-04).

## 2. Severity Classification

| Severity | Weight | Definition (abridged) | Checks |
|---|---|---|---|
| Critical | 10 | Directly exploitable without credentials, or leads to full account compromise | 5 |
| High | 5 | Low effort or one further condition; significant data or privilege impact | 9 |
| Medium | 2 | Weakens defence in depth; several conditions needed | 11 |
| Low | 1 | Hygiene gap with limited direct impact | 5 |

The severity is stored on each `FAIL` result, not looked up later, so historical scans are unaffected by later catalogue changes. Each scan also records its catalogue version.

## 3. Contextual Severity Rules

Implemented in `risk.apply_context`. Every adjustment records `severity_reason`, shown in the dashboard and report.

| Rule | Condition | Final severity | Rationale |
|---|---|---|---|
| R1 | `CS-S3-003` public ACL while `IgnorePublicAcls` is confirmed in force (account or bucket level) | Low | AWS currently ignores the grant, but a later settings change would expose the data, so it remains a finding |
| R2 | `CS-S3-004` public policy while `RestrictPublicBuckets` is confirmed in force | Low | As above, for bucket policies |
| R3 | `CS-S3-002` bucket Block Public Access off on a bucket with a public ACL or policy that R1/R2 did not neutralise | Critical | The missing control is actively contributing to real exposure |

**Conservative handling of uncertainty.** If a Block Public Access flag could not be read, the evidence value is `null` and no downgrade is applied. An unknown state is never treated as safe.

**Known limitation.** Severity is assessed per configuration, not by end-to-end reachability. A security group exposing SSH is rated High even when attached to no running instance. Reachability analysis is future work (`10-final-evaluation.md` §8).

## 4. Posture Score

```
score = 100 × (1 − Σ weight(severity) × FAIL  /  Σ weight(severity) × (PASS + FAIL))
```

- A `FAIL` uses its final severity, and a `PASS` uses the catalogue severity.
- `ERROR` and `NOT_APPLICABLE` results are excluded and reported separately.
- The score is a relative indicator for one account over time. It is not a compliance percentage and is not comparable across tools.

**Limitation shown by the first real scan.** Excluding `ERROR` results is the correct way to avoid inventing data, but a score can then cover only part of the account. In the first real scan (`09-phase7-integration-and-testing.md` §3), the score of 62.5 reflected IAM checks only, because an organization policy blocked 14 other results. The dashboard therefore states that such a score "covers only part of the account", and the report marks the assessment as incomplete.

## 5. Risk Acceptance (FR-18)

A user can accept a failed finding with a justification (minimum 10 characters), a named person and an optional expiry date. The rules are:

| Behaviour | Reason |
|---|---|
| The result remains `FAIL` | Acceptance does not change the configuration |
| The compliance status is unchanged | Accepting a risk does not make a control pass |
| The official score is unchanged, and a separate adjusted score excludes accepted findings | Accepted risk stays visible rather than improving the headline figure |
| Keyed by account, check and resource | It applies to future scans of the same resource |
| An expired acceptance stops applying | Decisions are periodically reconsidered |
| Revoking restores the original figures | The decision is reversible |
| The report lists accepted findings with a tag | The decision stays auditable |

Each of these behaviours has an automated test.

## 6. Remediation Recommendations

Every check in `checks.yaml` carries:

| Field | Purpose | Coverage |
|---|---|---|
| `rationale` | Why the weakness matters, in non-specialist language | 30 of 30 |
| `remediation.text` | Steps to take, usually through the AWS Console | 30 of 30 |
| `remediation.cli` | An equivalent AWS CLI template with placeholders such as `<BUCKET>` | 25 of 30. Omitted where no safe generic command exists (for example, root user actions that need the root sign-in). |
| `references` | Official AWS documentation | 30 of 30, all on `docs.aws.amazon.com` (tested) |

**Safety of recommended commands.** The commands are templates that the user must complete and run. They contain no real identifiers (tested), and CloudSentry never runs them. Where a change could disrupt a workload, the text says what to confirm first. For example, `CS-S3-001` advises checking that no bucket intentionally serves public content, and `CS-NET-007` advises confirming that applications use a recent AWS SDK.

**Not yet validated.** The recommendation text has not been reviewed by SME users, and the CLI templates have not been executed against real AWS. A sample should be run in the sandbox as part of the Phase 7 evaluation (`09-phase7-integration-and-testing.md` §5, step 8).

## 7. Scan Error Guidance (added from real-scan evidence)

The first real scan showed that a single "missing permission" message was wrong: all nine failed API calls were explicitly denied by an AWS Organizations service control policy, which no IAM permission can override. `summary.classify_scan_error` now gives each failed call a cause and a next step:

| Cause | Detected from | Guidance |
|---|---|---|
| Blocked by organization policy (SCP) | Message mentions a service control policy | Ask the organization administrator, or scan a permitted account or region |
| Blocked by permissions boundary | Message mentions a permissions boundary | Include the read action in the boundary |
| Blocked by resource policy | Message mentions a resource or resource control policy | Review that policy |
| Region or service not enabled | `OptInRequired` or matching message | Enable it, or remove the region |
| Credentials invalid or region disabled | Credential error codes | Refresh credentials; check the region |
| Missing read permission | Access-denied codes with no other cause | Attach `SecurityAudit` and `ViewOnlyAccess` |
| Network error | Connection error codes | Check network access to AWS |

## 8. Security Considerations

| Issue | Mitigation |
|---|---|
| A downgrade hides real exposure | R1/R2 apply only when the neutralising flag is confirmed, and the finding remains `FAIL` |
| Risk acceptance used to game the score | The official score and compliance status are unaffected; accepted findings stay in the report |
| A recommended command causes damage | Commands are never run by CloudSentry; prerequisites are stated in the text |
| Misleading partial scores | The score excludes errors and the UI and report state that the assessment is incomplete |

## 9. Testing (actual results)

| Area | Evidence |
|---|---|
| R1, R2, R3, including unknown flag state and unrelated buckets | `tests/unit/test_compliance_risk.py` |
| Score weights and exclusions, hand-computed | `tests/unit/test_engine.py` |
| Acceptance: adjusted score, unchanged compliance, expiry, duplicates, revocation, validation | `tests/api/test_reports_and_risk.py` |
| Remediation completeness, and no real identifiers in templates | `tests/api/test_reports_and_risk.py` |
| Error causes, including that SCP guidance does not suggest adding IAM permissions | `tests/api/test_reports_and_risk.py` |

All pass as part of the 220-test suite (run 2026-11-04). They verify the rules as specified. They do not show that the severity rubric matches an expert's judgement, which is a limitation noted in the final evaluation.

## 10. Verification Against Objectives

| Objective | Contribution |
|---|---|
| O1 Detection | Four-level severity with traceable contextual rules |
| O2 Compliance | Risk acceptance is prevented from altering compliance status |
| O3 SME usability | Plain-language rationale, steps, commands, and specific guidance when a scan is blocked |
