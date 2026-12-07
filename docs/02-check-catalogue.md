# CloudSentry — Check Catalogue, Compliance Mapping and Severity Rubric

**Document status:** v1.0. This is the design catalogue. `backend/cloudsentry/catalogue/checks.yaml` is the implemented source of truth: 32 checks (marked ✔ here) are implemented, and the 6 marked ○ are not. Severity, scope, status and CIS number in the tables below were compared with the YAML on 2026-11-04, and all 36 rows matched; CS-LOG-004 and CS-KMS-001 were added on 2026-12-06 (technical audit, `11-technical-audit.md`), so the catalogue now has 38 rows.

## 1. Conventions

- **Check ID** — `CS-<AREA>-<NNN>`. IDs are permanent; a retired check keeps its ID and is marked deprecated.
- **CIS** — CIS Amazon Web Services Foundations Benchmark **v3.0.0** control number. `EXT` = CloudSentry extension (no direct CIS control). *Numbers were cross-checked against the AWS Security Hub CSPM mapping table and Prowler's `cis_3.0_aws.json` (details in `frameworks.yaml`). Confirm them against the official benchmark PDF before the final report.*
- **NIST** — NIST Cybersecurity Framework 2.0 subcategory.
- **ISO** — ISO/IEC 27001:2022 Annex A control.
- **Mapping type** — CIS mappings are *direct* (the check implements the control's automated audit procedure). NIST and ISO mappings are *supporting* (the check provides technical evidence relevant to the control; the control itself also has process and governance requirements the tool cannot assess).
- **Scope** — `R` = evaluated per region; `G` = global (IAM, S3 account settings).
- **MVP** — ✔ implemented first; ○ stretch.

### Framework references used

| NIST CSF 2.0 | Meaning (abridged) |
|---|---|
| PR.AA-01 | Identities and credentials are managed |
| PR.AA-03 | Users, services and hardware are authenticated |
| PR.AA-05 | Access permissions are managed with least privilege |
| PR.DS-01 | Data-at-rest is protected |
| PR.DS-02 | Data-in-transit is protected |
| PR.DS-11 | Backups of data are created, protected and maintained |
| PR.PS-01 | Configuration management practices are established and applied |
| PR.PS-04 | Log records are generated and made available for monitoring |
| PR.IR-01 | Networks and environments are protected from unauthorised logical access |
| DE.CM-01 | Networks and network services are monitored |
| DE.CM-09 | Computing hardware, software and runtime environments are monitored |
| ID.RA-01 | Vulnerabilities in assets are identified |

| ISO/IEC 27001:2022 | Control |
|---|---|
| 5.15 | Access control |
| 5.16 | Identity management |
| 5.17 | Authentication information |
| 5.18 | Access rights |
| 5.23 | Information security for use of cloud services |
| 8.2 | Privileged access rights |
| 8.3 | Information access restriction |
| 8.5 | Secure authentication |
| 8.9 | Configuration management |
| 8.13 | Information backup |
| 8.15 | Logging |
| 8.16 | Monitoring activities |
| 8.20 | Networks security |
| 8.22 | Segregation of networks |
| 8.24 | Use of cryptography |

## 2. Severity Rubric

Severity is assigned per check from three factors, then fixed in the catalogue so results are reproducible.

| Factor | Question |
|---|---|
| **Exposure** | Is the weakness reachable from the internet / by any AWS principal without credentials? |
| **Impact** | What is the worst realistic outcome: account takeover, data disclosure, lateral movement, or reduced visibility? |
| **Exploitability** | Is exploitation direct (no further conditions) or does it require another weakness first? |

| Severity | Definition | Typical examples |
|---|---|---|
| **Critical** | Directly exploitable without credentials, or leads to full account compromise | Public S3 bucket via ACL/policy; root access keys; all ports open to `0.0.0.0/0` |
| **High** | Exploitable with low effort or one additional condition; significant data or privilege impact | Admin ports open to internet; console users without MFA; `*:*` policies; no CloudTrail |
| **Medium** | Weakens defence in depth or increases blast radius; exploitation needs several conditions | Weak password policy; stale credentials; IMDSv1; no default EBS encryption |
| **Low** | Hygiene / best-practice gap with limited direct impact | Multiple active keys; MFA Delete off; log file validation off |

**Contextual escalation (Phase 5):** a small number of documented rules may raise severity based on context — e.g. `CS-S3-002` (bucket-level Block Public Access off) escalates from Medium to Critical when the same bucket also fails `CS-S3-003` or `CS-S3-004`. Every escalation is recorded in the finding's evidence so the final severity remains traceable.

## 3. Identity and Access Management (IAM)

| ID | Title | Detection logic (read API → fail condition) | Sev | Scope | CIS | NIST | ISO | MVP |
|---|---|---|---|---|---|---|---|---|
| CS-IAM-001 | Root account has active access keys | `iam:GetAccountSummary` → `AccountAccessKeysPresent > 0` | Critical | G | 1.4 | PR.AA-01, PR.AA-05 | 8.2, 5.17 | ✔ |
| CS-IAM-002 | Root account MFA not enabled | `iam:GetAccountSummary` → `AccountMFAEnabled == 0` | Critical | G | 1.5 | PR.AA-03 | 8.5, 8.2 | ✔ |
| CS-IAM-003 | Root account used in last 90 days | Credential report → `<root_account>` `password_last_used` or `access_key_*_last_used_date` within 90 days | High | G | 1.7 | PR.AA-05 | 8.2 | ✔ |
| CS-IAM-004 | Password policy minimum length < 14 | `iam:GetAccountPasswordPolicy` → `MinimumPasswordLength < 14` or `NoSuchEntity` | Medium | G | 1.8 | PR.AA-01 | 5.17 | ✔ |
| CS-IAM-005 | Password policy does not prevent reuse | `iam:GetAccountPasswordPolicy` → `PasswordReusePrevention` absent or `< 24` | Low | G | 1.9 | PR.AA-01 | 5.17 | ✔ |
| CS-IAM-006 | Console user without MFA | Credential report → `password_enabled == true` and `mfa_active == false` | High | G | 1.10 | PR.AA-03 | 8.5 | ✔ |
| CS-IAM-007 | Credentials unused for ≥ 45 days | Credential report → active password/key with last use (or creation, if never used) ≥ 45 days ago | Medium | G | 1.12 | PR.AA-01 | 5.18 | ✔ |
| CS-IAM-008 | More than one active access key | Credential report → `access_key_1_active` and `access_key_2_active` both true | Low | G | 1.13 | PR.AA-01 | 5.17 | ✔ |
| CS-IAM-009 | Access key older than 90 days | Credential report → active key with `last_rotated` > 90 days | Medium | G | 1.14 | PR.AA-01 | 5.17 | ✔ |
| CS-IAM-010 | Policies attached directly to users | `iam:ListAttachedUserPolicies` / `ListUserPolicies` → non-empty | Low | G | 1.15 | PR.AA-05 | 5.15, 5.18 | ✔ |
| CS-IAM-011 | Customer policy grants full `*:*` admin | `iam:ListPolicies(Scope=Local, OnlyAttached=True)` + `GetPolicyVersion` → statement with `Effect=Allow`, `Action="*"`, `Resource="*"` | High | G | 1.16 | PR.AA-05 | 8.2 | ✔ |
| CS-IAM-012 | IAM Access Analyzer not enabled | `access-analyzer:ListAnalyzers` → no `ACTIVE` analyzer in region | Low | R | 1.20 | ID.RA-01, DE.CM-09 | 5.18 | ○ |
| CS-IAM-013 | Inline policy grants full `*:*` admin | `iam:Get{User,Group,Role}Policy` → same condition as CS-IAM-011 | High | G | EXT | PR.AA-05 | 8.2 | ○ |
| CS-IAM-014 | Role trust policy allows any principal | `iam:ListRoles` → trust statement `Principal: "*"` / `{"AWS":"*"}` without restricting `Condition` | Critical | G | EXT | PR.AA-05 | 5.15, 8.2 | ○ |

## 4. Storage (S3, EBS, RDS)

| ID | Title | Detection logic | Sev | Scope | CIS | NIST | ISO | MVP |
|---|---|---|---|---|---|---|---|---|
| CS-S3-001 | Account-level S3 Block Public Access not fully enabled | `s3control:GetPublicAccessBlock` → any of the 4 flags false or config absent | High | G | 2.1.4 | PR.DS-01, PR.AA-05 | 8.3, 5.23 | ✔ |
| CS-S3-002 | Bucket-level Block Public Access not fully enabled | `s3:GetPublicAccessBlock` → any flag false or absent | Medium* | G | 2.1.4 | PR.DS-01 | 8.3 | ✔ |
| CS-S3-003 | Bucket ACL grants public access | `s3:GetBucketAcl` → grantee URI `AllUsers` or `AuthenticatedUsers` | Critical | G | EXT | PR.DS-01, PR.AA-05 | 8.3, 5.15 | ✔ |
| CS-S3-004 | Bucket policy grants public access | `s3:GetBucketPolicyStatus` → `IsPublic == true` | Critical | G | EXT | PR.DS-01, PR.AA-05 | 8.3, 5.15 | ✔ |
| CS-S3-005 | Bucket policy does not deny insecure (HTTP) transport | `s3:GetBucketPolicy` → no `Deny` statement with `aws:SecureTransport = false` | Medium | G | 2.1.1 | PR.DS-02 | 8.24 | ✔ |
| CS-S3-006 | MFA Delete not enabled | `s3:GetBucketVersioning` → `MFADelete != Enabled` | Low | G | 2.1.2 | PR.DS-11 | 8.13 | ○ |
| CS-S3-007 | Versioning not enabled | `s3:GetBucketVersioning` → `Status != Enabled` | Low | G | EXT | PR.DS-11 | 8.13 | ✔ |
| CS-S3-008 | Server access logging disabled | `s3:GetBucketLogging` → no `LoggingEnabled` | Low | G | EXT | PR.PS-04 | 8.15 | ○ |
| CS-EBS-001 | EBS default encryption disabled | `ec2:GetEbsEncryptionByDefault` → `false` | Medium | R | 2.2.1 | PR.DS-01 | 8.24 | ✔ |
| CS-RDS-001 | RDS instance publicly accessible | `rds:DescribeDBInstances` → `PubliclyAccessible == true` | High | R | 2.3.3 | PR.IR-01, PR.DS-01 | 8.20, 8.3 | ✔ |
| CS-RDS-002 | RDS storage not encrypted | `rds:DescribeDBInstances` → `StorageEncrypted == false` | Medium | R | 2.3.1 | PR.DS-01 | 8.24 | ✔ |

\* Escalated to Critical when the bucket also fails CS-S3-003 or CS-S3-004 (see §2).

> Note: S3 buckets are global resources but have a home region; S3 API calls are made against each bucket's region (`s3:GetBucketLocation`) to avoid redirect errors.

## 5. Network Security

Remote administration ports are TCP 22 (SSH) and 3389 (RDP), as defined by CIS 5.1–5.3. Database ports for CS-NET-006: 1433, 1521, 3306, 5432, 6379, 9200, 27017.

| ID | Title | Detection logic | Sev | Scope | CIS | NIST | ISO | MVP |
|---|---|---|---|---|---|---|---|---|
| CS-NET-001 | Security group allows `0.0.0.0/0` to admin ports | `ec2:DescribeSecurityGroups` → ingress rule with `CidrIp 0.0.0.0/0` whose port range covers 22 or 3389 (or protocol `-1`) | High | R | 5.2 | PR.IR-01 | 8.20, 8.22 | ✔ |
| CS-NET-002 | Security group allows `::/0` to admin ports | as CS-NET-001 with `CidrIpv6 ::/0` | High | R | 5.3 | PR.IR-01 | 8.20, 8.22 | ✔ |
| CS-NET-003 | Network ACL allows `0.0.0.0/0` / `::/0` to admin ports | `ec2:DescribeNetworkAcls` → ingress `Allow` entry, any-source, covering 22/3389 | Medium | R | 5.1 | PR.IR-01 | 8.20 | ✔ |
| CS-NET-004 | Default security group permits traffic | `ec2:DescribeSecurityGroups(group-name=default)` → any ingress or egress rule | Medium | R | 5.4 | PR.IR-01 | 8.22 | ✔ |
| CS-NET-005 | Security group allows all traffic from internet | ingress `IpProtocol -1` or port range 0–65535 from `0.0.0.0/0` / `::/0` | Critical | R | EXT | PR.IR-01 | 8.20 | ✔ |
| CS-NET-006 | Security group exposes database ports to internet | ingress from any-source covering a database port listed above | High | R | EXT | PR.IR-01, PR.DS-01 | 8.20, 8.22 | ✔ |
| CS-NET-007 | EC2 instance allows IMDSv1 | `ec2:DescribeInstances` → `MetadataOptions.HttpTokens != required` (and endpoint enabled) | Medium | R | 5.6 | PR.PS-01 | 8.9 | ✔ |
| CS-NET-008 | VPC flow logs disabled | `ec2:DescribeVpcs` + `DescribeFlowLogs` → VPC with no active flow log | Medium | R | 3.7 | DE.CM-01, PR.PS-04 | 8.15, 8.16 | ✔ |

## 6. Logging and Monitoring (foundational)

| ID | Title | Detection logic | Sev | Scope | CIS | NIST | ISO | MVP |
|---|---|---|---|---|---|---|---|---|
| CS-LOG-001 | No active multi-region CloudTrail trail | `cloudtrail:DescribeTrails` + `GetTrailStatus` → no trail with `IsMultiRegionTrail` and `IsLogging` | High | G | 3.1 | PR.PS-04, DE.CM-09 | 8.15 | ✔ |
| CS-LOG-002 | CloudTrail log file validation disabled | `cloudtrail:DescribeTrails` → `LogFileValidationEnabled == false` | Low | G | 3.2 | PR.PS-04 | 8.15 | ✔ |
| CS-LOG-003 | AWS Config not recording | `config:DescribeConfigurationRecorderStatus` → no recorder with `recording == true` | Medium | R | 3.3 | PR.PS-01, DE.CM-09 | 8.9, 8.16 | ○ |
| CS-LOG-004 | CloudTrail logs not encrypted with a KMS key | `cloudtrail:DescribeTrails` → trail has no `KmsKeyId` (SSE-S3 only) | Medium | G | 3.5 | PR.DS-01, PR.PS-04 | 8.24, 8.15 | ✔ |

## 6a. Encryption Keys (KMS)

| ID | Title | Detection logic | Sev | Scope | CIS | NIST | ISO | MVP |
|---|---|---|---|---|---|---|---|---|
| CS-KMS-001 | Customer managed KMS key rotation disabled | `kms:ListKeys` + `DescribeKey` (customer managed, enabled, symmetric, AWS_KMS origin) → `GetKeyRotationStatus.KeyRotationEnabled == false` | Medium | R | 3.6 | PR.DS-01, PR.PS-01 | 8.24 | ✔ |

## 7. Coverage Summary

| Area | Total | MVP | CIS-mapped | Extensions |
|---|---|---|---|---|
| IAM | 14 | 11 | 12 | 2 |
| Storage | 11 | 9 | 7 | 4 |
| Network | 8 | 8 | 6 | 2 |
| Logging | 4 | 3 | 4 | 0 |
| Encryption (KMS) | 1 | 1 | 1 | 0 |
| **Total** | **38** | **32** | **30** | **8** |

CIS AWS Foundations v3.0.0 also contains manual controls (e.g. 1.1 contact details, 2.1.3 data classification) and Section 4 monitoring metric-filter controls. These are **not** assessed by CloudSentry and will be listed in the report as "not assessed", so framework coverage percentages are never overstated.

## 8. Result Semantics

| Status | Meaning |
|---|---|
| `PASS` | Resource evaluated; configuration satisfies the check |
| `FAIL` | Resource evaluated; configuration violates the check |
| `ERROR` | Check could not be evaluated (permission denied, throttling, API error). Never counted as PASS; shown prominently in dashboard and report |
| `NOT_APPLICABLE` | No in-scope resource exists for this check in the region (e.g. no RDS instances) |
