# CloudSentry backend

FastAPI service with the read-only AWS scanning engine.

## Requirements

- Python 3.11–3.13
- An AWS profile configured locally that uses **read-only** permissions
  (AWS managed policies `SecurityAudit` + `ViewOnlyAccess`). Prefer IAM Identity Center:

```bash
aws configure sso --profile cloudsentry-sandbox
```

CloudSentry never asks for or stores access keys. You choose a profile by name; boto3 resolves the credentials.

## Install

```bash
py -3.13 -m venv .venv
```

```bash
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

(macOS/Linux: `python3 -m venv .venv && .venv/bin/pip install -e ".[dev]"`)

## Run

```bash
.venv\Scripts\python.exe -m cloudsentry
```

The API listens on `http://127.0.0.1:8000` only. Interactive API docs: `http://127.0.0.1:8000/docs`.

Typical flow:

1. `GET /api/profiles` lists local profile names.
2. `POST /api/accounts` `{"display_name": "Sandbox", "profile_name": "cloudsentry-sandbox", "default_regions": ["ap-southeast-1"]}` verifies the identity with `sts:GetCallerIdentity` and stores the account ID.
3. `POST /api/scans` `{"account_id": 1}` starts a scan in the background.
4. Poll `GET /api/scans/1` until `status` is `completed`, `partial` or `failed`.
5. `GET /api/scans/1/results?status=FAIL` and `GET /api/scans/1/errors`.

### Settings (environment variables)

| Variable | Default |
|---|---|
| `CLOUDSENTRY_DATA_DIR` | `~/.cloudsentry` |
| `CLOUDSENTRY_DATABASE_URL` | `sqlite:///<data dir>/cloudsentry.db` |
| `CLOUDSENTRY_CORS_ORIGINS` | `http://localhost:5173,http://127.0.0.1:5173` |

## Test

```bash
.venv\Scripts\python.exe -m pytest
```

Tests use [moto](https://github.com/getmoto/moto) and dummy credentials; they cannot reach a real AWS account.

Security tooling:

```bash
.venv\Scripts\python.exe -m bandit -r cloudsentry
```

```bash
.venv\Scripts\python.exe -m pip_audit
```

## Evaluate

Score a scan against the sandbox ground truth, measure timing, compare with Prowler, or create the mapping review sheet. The full procedure is in `docs/09-phase7-integration-and-testing.md` §5.

```bash
.venv\Scripts\python.exe -m cloudsentry.evaluation --help
```

## Adding a check

1. Add an entry to `cloudsentry/catalogue/checks.yaml` (metadata, severity, remediation, mappings).
2. Implement a function in `cloudsentry/checks/<area>.py` decorated with `@check("CS-XXX-NNN")` that reads from the snapshot and yields `Finding` objects.
3. Add PASS and FAIL unit tests in `tests/unit/test_checks.py`.

If the code and catalogue disagree, the engine refuses to start.
