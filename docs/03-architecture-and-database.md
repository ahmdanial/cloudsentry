# CloudSentry — Phase 2: System Architecture and Database Design

**Document status:** v1.0 — Phase 2 design. Differences between this design and the final system are recorded in `04-phase3-scanning-engine.md` §3, `05-phase4-detection-and-compliance.md` §4 and `08-phase6-dashboard-and-reporting.md` §5. In particular, the test environment uses AWS CLI scripts rather than Terraform.

## 1. Technical Approach

CloudSentry is a self-hosted, single-user web application with three tiers:

1. **Frontend** — the existing React + Vite app (`cloudsentry-sme/`), rewired to consume the REST API. It never handles AWS credentials.
2. **Backend** — a Python FastAPI service bound to `127.0.0.1`, containing the scanning engine, rule engine, compliance mapper, risk scorer and report generator.
3. **Persistence** — SQLite via SQLAlchemy 2.x, migrations via Alembic. SQLite suits a single-user SME deployment and needs no server; the ORM keeps a path open to PostgreSQL.

The central design decision is to **separate collection from evaluation**:

- *Collectors* call read-only AWS APIs and build an in-memory **configuration snapshot** (plain Python dataclasses / dicts).
- *Checks* are pure functions over that snapshot. They never call AWS.

Benefits: (a) every check is unit-testable with JSON fixtures, without AWS access; (b) each AWS API is called once per scan even if several checks use it; (c) the exact evidence a check evaluated can be stored with its result, giving traceability; (d) collection failures are isolated and surfaced as `ERROR` results.

## 2. Architecture

```mermaid
flowchart LR
    subgraph User machine
        UI[React dashboard<br/>localhost:5173]
        subgraph Backend [FastAPI backend - 127.0.0.1:8000]
            API[REST API<br/>Pydantic validation]
            ORCH[Scan orchestrator]
            COL[Collectors<br/>IAM, S3, EC2/VPC, RDS,<br/>CloudTrail, Config, Access Analyzer]
            SNAP[(Configuration<br/>snapshot)]
            ENG[Rule engine<br/>check registry]
            MAP[Compliance mapper<br/>CIS / NIST CSF / ISO]
            RISK[Risk scorer<br/>severity + posture score]
            REP[Report generator<br/>HTML / PDF]
            DB[(SQLite)]
        end
        CAT[Check catalogue<br/>checks.yaml]
        AWSCFG[~/.aws profile<br/>read-only role]
    end
    AWS[(AWS account<br/>read-only APIs)]

    UI -- HTTP JSON --> API
    API --> ORCH
    ORCH --> COL
    COL -- boto3 Session profile_name --> AWSCFG
    COL -- Describe/Get/List --> AWS
    COL --> SNAP
    SNAP --> ENG
    CAT --> ENG
    CAT --> MAP
    ENG --> MAP --> RISK --> DB
    API --> DB
    API --> REP
    REP --> DB
```

### Scan sequence

```mermaid
sequenceDiagram
    participant U as User (UI)
    participant A as API
    participant O as Orchestrator
    participant C as Collectors
    participant E as Rule engine
    participant D as Database
    U->>A: POST /api/scans {account_id, regions}
    A->>D: insert scan(status=pending)
    A-->>U: 202 Accepted {scan_id}
    A->>O: run in background task
    O->>C: sts:GetCallerIdentity (verify account matches)
    O->>C: collect global (IAM, S3) and per-region resources
    C-->>O: snapshot + collection errors
    O->>E: evaluate all enabled checks
    E-->>O: results (PASS/FAIL/ERROR/N_A + evidence)
    O->>D: store results, errors, score; status=completed|partial|failed
    U->>A: GET /api/scans/{id} (poll every 2 s)
    A-->>U: status, progress, summary
```

## 3. Components

| Component | Responsibility | Key libraries |
|---|---|---|
| `api/` | HTTP routes, request/response schemas, CORS, error handlers | FastAPI, Pydantic v2 |
| `aws/session.py` | Create `boto3.Session(profile_name=...)`, verify identity, configure retries (`botocore.config.Config(retries={"mode": "adaptive", "max_attempts": 10})`) | boto3 |
| `collectors/` | One module per AWS service; uses paginators; converts `ClientError` into structured collection errors | boto3 |
| `snapshot.py` | Typed container for collected data, keyed by service and region | dataclasses |
| `checks/` | One module per area; each check registered with `@check("CS-S3-004")`; returns a list of `CheckResult` | — |
| `catalogue/checks.yaml` | Single source of truth for check metadata: title, description, severity, rationale, remediation (console + CLI), framework mappings, references | PyYAML |
| `engine.py` | Loads catalogue, validates every registered check has catalogue metadata (and vice versa) at start-up, runs checks, catches exceptions per check | — |
| `scoring.py` | Severity escalation rules, posture score, framework coverage | — |
| `reports/` | Jinja2 templates (autoescape on) → HTML; HTML → PDF | Jinja2, PDF library chosen in Phase 6 |
| `db/` | SQLAlchemy models, Alembic migrations, repository functions | SQLAlchemy, Alembic |

### Proposed directory layout

```
FYP/
├── backend/
│   ├── cloudsentry/
│   │   ├── api/            routes_accounts.py, routes_scans.py, routes_reports.py, schemas.py
│   │   ├── aws/            session.py
│   │   ├── collectors/     iam.py, s3.py, ec2.py, rds.py, cloudtrail.py, config.py
│   │   ├── checks/         iam.py, s3.py, storage.py, network.py, logging.py
│   │   ├── catalogue/      checks.yaml, frameworks.yaml
│   │   ├── db/             models.py, session.py
│   │   ├── reports/        templates/, generator.py
│   │   ├── engine.py, scoring.py, snapshot.py, config.py, main.py
│   ├── tests/              unit/ (fixtures), integration/ (moto), e2e/ (sandbox account)
│   ├── alembic/
│   ├── pyproject.toml
├── cloudsentry-sme/        existing React frontend
├── testbed/                Terraform for secure + misconfigured test resources
└── docs/
```

## 4. Posture Score

Severity weights: Critical = 10, High = 5, Medium = 2, Low = 1.

```
score = 100 × (1 − Σ weight(sev) × FAIL_count  /  Σ weight(sev) × (PASS_count + FAIL_count))
```

- Only `PASS` and `FAIL` results enter the formula. `ERROR` and `NOT_APPLICABLE` are excluded and reported separately, with a warning when `ERROR` results exceed 5 % of evaluations ("score may be incomplete").
- Risk-accepted findings (FR-18) are excluded from the numerator and listed separately.
- The score is a relative indicator for tracking improvement over time within one account. It is **not** a compliance percentage and is not comparable across tools.

Framework coverage, per framework and per control: a control is shown as *Failed* if any mapped check fails, *Passed* if all mapped checks pass, *Incomplete* if any mapped check errored, and *Not assessed* if no CloudSentry check maps to it.

## 5. Database Design

### 5.1 Entity relationships

```mermaid
erDiagram
    AWS_ACCOUNT ||--o{ SCAN : has
    SCAN ||--o{ CHECK_RESULT : produces
    SCAN ||--o{ SCAN_ERROR : records
    SCAN ||--o{ REPORT : generates
    CHECK_DEFINITION ||--o{ CHECK_RESULT : "evaluated as"
    CHECK_DEFINITION ||--o{ CONTROL_MAPPING : "maps to"
    CHECK_RESULT ||--o| RISK_ACCEPTANCE : "may have"
```

### 5.2 Schema (SQLite DDL; implemented via SQLAlchemy models)

```sql
CREATE TABLE aws_account (
    id              INTEGER PRIMARY KEY,
    display_name    TEXT    NOT NULL,
    aws_account_id  TEXT    NOT NULL CHECK (length(aws_account_id) = 12),
    profile_name    TEXT    NOT NULL,          -- name only; never keys (SR-02)
    default_regions TEXT    NOT NULL,          -- JSON array, e.g. ["ap-southeast-1"]
    created_at      TEXT    NOT NULL,
    UNIQUE (aws_account_id, profile_name)
);

CREATE TABLE check_definition (                 -- seeded from checks.yaml
    id                TEXT PRIMARY KEY,          -- e.g. 'CS-S3-004'
    title             TEXT NOT NULL,
    category          TEXT NOT NULL CHECK (category IN ('IAM','Storage','Network','Logging')),
    service           TEXT NOT NULL,
    description       TEXT NOT NULL,
    rationale         TEXT NOT NULL,
    default_severity  TEXT NOT NULL CHECK (default_severity IN ('Critical','High','Medium','Low')),
    scope             TEXT NOT NULL CHECK (scope IN ('global','regional')),
    remediation_text  TEXT NOT NULL,
    remediation_cli   TEXT,
    references_json   TEXT NOT NULL,             -- JSON array of URLs
    catalogue_version TEXT NOT NULL,
    deprecated        INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE control_mapping (
    id            INTEGER PRIMARY KEY,
    check_id      TEXT NOT NULL REFERENCES check_definition(id),
    framework     TEXT NOT NULL CHECK (framework IN ('CIS_AWS_3.0.0','NIST_CSF_2.0','ISO27001_2022')),
    control_id    TEXT NOT NULL,                 -- '2.1.4', 'PR.DS-01', '8.3'
    control_title TEXT NOT NULL,
    mapping_type  TEXT NOT NULL CHECK (mapping_type IN ('direct','supporting')),
    UNIQUE (check_id, framework, control_id)
);

CREATE TABLE scan (
    id                INTEGER PRIMARY KEY,
    account_id        INTEGER NOT NULL REFERENCES aws_account(id) ON DELETE CASCADE,
    status            TEXT NOT NULL CHECK (status IN ('pending','running','completed','partial','failed')),
    regions           TEXT NOT NULL,             -- JSON array actually scanned
    caller_arn        TEXT,                      -- identity used, from sts:GetCallerIdentity
    engine_version    TEXT NOT NULL,
    catalogue_version TEXT NOT NULL,
    started_at        TEXT,
    finished_at       TEXT,
    duration_ms       INTEGER,
    posture_score     REAL,
    count_pass        INTEGER, count_fail INTEGER, count_error INTEGER, count_na INTEGER,
    failure_reason    TEXT                       -- set only when status='failed'
);

CREATE TABLE check_result (
    id             INTEGER PRIMARY KEY,
    scan_id        INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    check_id       TEXT    NOT NULL REFERENCES check_definition(id),
    status         TEXT    NOT NULL CHECK (status IN ('PASS','FAIL','ERROR','NOT_APPLICABLE')),
    severity       TEXT    CHECK (severity IN ('Critical','High','Medium','Low')),  -- final severity, set for FAIL
    severity_reason TEXT,                        -- e.g. 'escalated: bucket also public via ACL'
    region         TEXT    NOT NULL,             -- 'global' for global checks
    resource_type  TEXT    NOT NULL,             -- 'AWS::S3::Bucket'
    resource_id    TEXT    NOT NULL,             -- ARN where available
    message        TEXT    NOT NULL,             -- human-readable result
    evidence_json  TEXT    NOT NULL,             -- minimal evaluated attributes (SR-06)
    created_at     TEXT    NOT NULL
);
CREATE INDEX ix_result_scan_status ON check_result(scan_id, status);
CREATE INDEX ix_result_check       ON check_result(check_id);

CREATE TABLE scan_error (
    id          INTEGER PRIMARY KEY,
    scan_id     INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    service     TEXT NOT NULL,
    region      TEXT NOT NULL,
    api_call    TEXT NOT NULL,                   -- 's3:GetBucketPolicyStatus'
    error_code  TEXT NOT NULL,                   -- 'AccessDenied'
    message     TEXT NOT NULL,
    affected_checks TEXT NOT NULL                -- JSON array of check IDs
);

CREATE TABLE risk_acceptance (                  -- FR-18 (Could)
    id              INTEGER PRIMARY KEY,
    account_id      INTEGER NOT NULL REFERENCES aws_account(id) ON DELETE CASCADE,
    check_id        TEXT NOT NULL REFERENCES check_definition(id),
    resource_id     TEXT NOT NULL,
    justification   TEXT NOT NULL,
    accepted_by     TEXT NOT NULL,
    accepted_at     TEXT NOT NULL,
    expires_at      TEXT,
    UNIQUE (account_id, check_id, resource_id)
);

CREATE TABLE report (
    id            INTEGER PRIMARY KEY,
    scan_id       INTEGER NOT NULL REFERENCES scan(id) ON DELETE CASCADE,
    format        TEXT NOT NULL CHECK (format IN ('html','pdf')),
    file_path     TEXT NOT NULL,                 -- under the configured reports directory only
    sha256        TEXT NOT NULL,                 -- integrity of generated file
    generated_at  TEXT NOT NULL
);
```

Design notes:
- `PASS` results are stored (not only failures) so coverage, score and trend can be recomputed and audited.
- `severity` on `check_result` is a snapshot, so historical scans are unaffected by later catalogue changes; `catalogue_version` on `scan` records which catalogue was used.
- Risk acceptance is keyed on account + check + resource, so it carries across scans and can expire.
- All timestamps are ISO-8601 UTC.

## 6. REST API (draft)

| Method | Path | Purpose |
|---|---|---|
| GET | `/api/health` | Liveness |
| GET | `/api/profiles` | List AWS profile **names** available locally (`boto3.Session().available_profiles`) |
| POST | `/api/accounts` | Register account `{display_name, profile_name, default_regions}`; server verifies via `sts:GetCallerIdentity` and stores the returned account ID |
| GET | `/api/accounts` | List accounts |
| POST | `/api/scans` | Start scan `{account_id, regions?}` → `202 {scan_id}`; rejects if a scan for that account is already running |
| GET | `/api/scans?account_id=` | Scan history (for trend) |
| GET | `/api/scans/{id}` | Status, progress, summary, score |
| GET | `/api/scans/{id}/results?status=&severity=&category=&framework=&region=` | Filterable findings |
| GET | `/api/scans/{id}/compliance` | Per-framework control coverage |
| GET | `/api/scans/{id}/errors` | Collection errors |
| GET | `/api/checks` | Catalogue with mappings |
| POST | `/api/scans/{id}/reports` | Generate report `{format}` |
| GET | `/api/reports/{id}/download` | Download generated report |
| POST/DELETE | `/api/risk-acceptances` | Accept / revoke risk (Could) |

Region inputs are validated against `boto3.Session().get_available_regions("ec2")`; profile names are validated against the locally available list, preventing arbitrary strings reaching boto3.

## 7. AWS Access Model

Recommended setup for an SME (documented in the user README in Phase 8):

1. In the target account, create an IAM role (or IAM Identity Center permission set) named `CloudSentryReadOnly` with **only** the AWS managed policies `arn:aws:iam::aws:policy/SecurityAudit` and `arn:aws:iam::aws:policy/job-function/ViewOnlyAccess`.
2. On the machine running CloudSentry, configure a profile with short-lived credentials, preferably `aws configure sso`. Long-lived IAM user access keys are discouraged.
3. Register the profile name in CloudSentry.

The backend additionally enforces read-only behaviour in code: a botocore `before-call` event hook rejects any operation whose name does not start with `Describe`, `Get`, `List`, or is exactly `GenerateCredentialReport`. This is defence in depth in case a profile with broader permissions is used.

## 8. Security Design (threat model, STRIDE)

| Threat | Example against CloudSentry | Mitigation |
|---|---|---|
| **S**poofing | Another local process or website calls the API | Bind to `127.0.0.1`; strict CORS allow-list; optional local API token in Phase 6 |
| **T**ampering | Malicious resource names/tags/policy text inject script into dashboard or report (stored XSS) | React escapes by default; no `dangerouslySetInnerHTML`; Jinja2 autoescape; CSP header on report HTML |
| **R**epudiation | Unclear which identity performed a scan | Store `caller_arn`, timestamps, engine and catalogue version per scan |
| **I**nformation disclosure | Credentials leak via logs, DB, frontend | No credentials handled by app (SR-02); log redaction filter; evidence minimisation (SR-06); DB and reports in user-only directory |
| **D**enial of service | API throttling or huge accounts stall scans | Adaptive retries, paginators, per-service timeouts, scan concurrency of 1 per account |
| **E**levation of privilege | Tool used with an admin profile accidentally modifies resources | Read-only policies + code-level operation allow-list (§7); no remediation code paths |

Additional: path traversal on report download is prevented by looking reports up by database ID only, never by user-supplied path.

## 9. Testing Strategy (per layer)

| Level | What | How |
|---|---|---|
| Unit — checks | Each check produces correct PASS/FAIL/N_A for crafted snapshots, including edge cases (port ranges covering 22, `-1` protocol, IPv6, missing policy) | pytest + JSON fixtures; ≥ 1 pass and ≥ 1 fail fixture per check |
| Unit — engine | Catalogue/registry consistency; check exceptions become `ERROR`; collection errors propagate to affected checks | pytest |
| Unit — scoring | Score formula, escalation rules, coverage aggregation | pytest with hand-computed expected values |
| Integration — collectors | Collectors parse API responses and handle `AccessDenied`, pagination | `moto` mock AWS + botocore `Stubber` for APIs moto does not support |
| API | Validation, status codes, CORS, filtering | FastAPI `TestClient` |
| Security | Secrets, dependencies, static analysis | gitleaks, pip-audit, npm audit, bandit |
| End-to-end | Accuracy evaluation against ground truth | Terraform testbed in sandbox account (Phase 7 metrics, see `01-requirements-analysis.md` §8) |

## 10. Phase 2 Verification Against Objectives

| Objective | How the design addresses it |
|---|---|
| O1 Automated detection | Collector → snapshot → rule engine pipeline; 36 catalogued checks (30 MVP); explicit ERROR semantics prevents silent false negatives |
| O2 Compliance assessment | `control_mapping` table links every check to CIS v3.0.0 (direct) and NIST CSF 2.0 / ISO 27001:2022 (supporting); coverage computed per control with "not assessed" shown |
| O3 SME usability | Dashboard API for score, severity, trend; plain-language remediation stored per check; no credential entry in UI |

## 11. Frontend Migration Notes (existing `cloudsentry-sme/`)

To be done in Phase 6, recorded here so nothing is lost:
- Remove the hardcoded `CHECKS` mock array and simulated scan progress.
- Remove the Access Key / Secret Key form; replace with a profile selector from `GET /api/profiles`.
- Remove the client-side Gemini API call and hardcoded key. If an AI explanation feature is kept, it must move behind a backend endpoint reading the key from an environment variable, and must send only check metadata, never account identifiers or resource names, to the third-party API.
- Rename `package.json` `name` from `cloudguard-sme` to `cloudsentry-sme` for consistency.
