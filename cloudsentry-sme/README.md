# CloudSentry SME — frontend

React + Vite dashboard for CloudSentry. It shows **real scan results** from the CloudSentry backend; there is no mock or sample data.

The browser never sees AWS credentials. You pick a **named AWS profile** that exists on this computer, and the backend (`../backend`) scans the account read-only with that profile.

```
Browser (localhost:5173) ──/api──▶ Vite proxy ──▶ CloudSentry API (127.0.0.1:8000) ──read-only boto3──▶ AWS
```

## Scan a real AWS account

### 1. Create a read-only identity in the AWS account

Give it **only** these AWS managed policies:

- `SecurityAudit`
- `ViewOnlyAccess`

Recommended: an IAM Identity Center permission set named `CloudSentryReadOnly`. Alternatives are an IAM role you assume, or, least preferred, an IAM user with an access key.

### 2. Create a local AWS profile for it

With IAM Identity Center (short-lived credentials, recommended):

```bash
aws configure sso --profile cloudsentry
```

```bash
aws sso login --profile cloudsentry
```

Or with an access key (stored by the AWS CLI in `~/.aws/credentials`, never in CloudSentry):

```bash
aws configure --profile cloudsentry
```

Check that it works:

```bash
aws sts get-caller-identity --profile cloudsentry
```

> Avoid scanning with an administrator profile such as `default` if it holds admin keys. CloudSentry blocks every non-read-only API call in code, but least privilege is still the safer choice.

### 3. Start the backend

```bash
cd ../backend
```

```bash
.venv\Scripts\python.exe -m cloudsentry
```

### 4. Start the frontend

```bash
npm install
```

```bash
npm run dev
```

Open **http://127.0.0.1:5173**.

### 5. Run the scan

1. **Connect an AWS account**: enter a name, choose the `cloudsentry` profile, and pick the regions where you run resources (e.g. `ap-southeast-1`).
2. **Verify & add account**: the backend calls `sts:GetCallerIdentity` and records the 12-digit account ID.
3. The scan starts automatically, and progress updates live. A small account usually takes well under a minute.
4. The dashboard opens with:
   - **Overview**: posture score, open findings by severity, results by category, score trend, priority findings
   - **Findings**: every resource-level result with filters; expand a result for evidence, remediation (console steps and CLI), framework mappings and *Accept risk*
   - **Compliance**: CIS AWS Foundations v3.0.0, NIST CSF 2.0 and ISO/IEC 27001:2022 control coverage (mapping indicators only, not certification)
   - **Scan errors**: API calls that failed. Those checks show as ERROR, never as PASS.
   - **Download PDF report**: the PDF assessment report (account ID redacted); **HTML report** opens the same report in the browser

Use **← Accounts** to rescan or to open previous results.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| "Cannot reach the CloudSentry backend" | Start the backend (step 3). It must listen on `127.0.0.1:8000`. |
| "No AWS profiles were found" | Create a profile (step 2), then reload the page. |
| "Could not verify AWS identity" | The profile has no valid credentials. For SSO, run `aws sso login --profile <name>`. |
| Many `AccessDenied` scan errors | The identity is missing `SecurityAudit` / `ViewOnlyAccess`. |
| Errors only in one region | The region is not enabled for the account (opt-in region). Remove it from the scan. |
| Scan fails with "now resolves to account …" | The profile now points to a different AWS account than when it was registered. Register it again as a new account. |

## Development

```bash
npm run lint
```

```bash
npm run build
```

Source layout: `src/api.js` (API client), `src/ConnectPage.jsx` (profiles, accounts, scan progress), `src/Dashboard.jsx` (results), `src/ui.jsx` and `src/theme.js` (shared UI).
