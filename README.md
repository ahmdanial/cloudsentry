# CloudSentry

**Automated Cloud Security Misconfiguration and Compliance Assessment Tool for Small and Medium Enterprises (SMEs)**

CloudSentry is a self-hosted tool that scans an AWS account using read-only access, detects security misconfigurations, classifies them by severity, maps them to recognised frameworks and explains how to fix them. It never changes your account.

> Framework mappings are technical indicators, not a certification or audit. See [the limitations](docs/10-final-evaluation.md#7-limitations).

## Features

- **32 automated checks** across the six in-scope services: IAM, S3, EC2 (security groups, NACLs, flow logs, IMDS, EBS), CloudTrail, RDS and KMS
- **Compliance mapping** to CIS AWS Foundations v3.0.0, NIST CSF 2.0 and ISO/IEC 27001:2022, with a per-framework score (passed ÷ (passed + failed) mapped controls)
- **Severity classification** (Critical, High, Medium, Low) with documented rules
- **Remediation guidance** with console steps and CLI templates
- **Dashboard** with score, trend, filters and control coverage
- **Scan comparison**: what changed since the previous scan (new issues, fixed issues, score and compliance changes), on the dashboard and in the PDF report
- **PDF assessment report** (executive summary, severity classification, compliance score breakdown, findings, remediation), an HTML report view, and recorded risk acceptance

## Security design

- Read-only: a code-level guard blocks any AWS operation that isn't read-only
- No credential handling: you pick a local AWS profile by name, and the app never sees your keys
- No automatic remediation
- Failed checks are reported as `ERROR`, never as `PASS`
- Local only: the API binds to `127.0.0.1` and validates the `Host` header and CORS origin

## Quick start

```bash
cd cloudsentry/backend
```

```bash
py -3.13 -m venv .venv
```

```bash
.venv\Scripts\python.exe -m pip install -e ".[dev]"
```

```bash
.venv\Scripts\python.exe -m cloudsentry
```

In a second terminal:

```bash
cd cloudsentry/cloudsentry-sme
```

```bash
npm install
```

```bash
npm run dev
```

Open http://127.0.0.1:5173. You'll need a local AWS profile with `SecurityAudit` and `ViewOnlyAccess`; the [user guide](docs/user-guide.md) walks through it.

## Demo mode (no AWS account needed)

Demo mode runs CloudSentry against **four simulated AWS accounts** (emulated in-process with moto). Use it for presentations, supervisor demos and trying the tool out. No real AWS account is contacted, no AWS profile is needed and there is no cost. The UI shows a **Demo mode** banner, and every HTML and PDF report is marked **DEMO DATA**.

Start the backend in demo mode, then start the frontend as usual:

```bash
cd cloudsentry/backend
```

```bash
.venv\Scripts\python.exe -m pip install -e ".[demo]"
```

```bash
.venv\Scripts\python.exe -m cloudsentry --demo
```

On the Connect page, pick one of these profiles and the region `us-east-1`:

| Profile | Simulated business | What you will see |
|---|---|---|
| `demo-retail-shop` | Retail shop | 6 failed checks (2 Critical, 4 High): public S3 bucket, user without MFA, SSH open, no CloudTrail. Posture 79.8 |
| `demo-dental-clinic` | Dental clinic | 3 failed (2 High, 1 Medium): SSH and RDP open, KMS rotation off. Posture 92.9 |
| `demo-accounting-firm` | Accounting firm | 0 failed: every check passes. Posture 100 |
| `demo-tech-startup` | Tech startup | 3 failed (2 High, 1 Medium): user without MFA, RDP open, KMS rotation off. Posture 92.9 |

Demo data lives in a new temporary folder and starts fresh every time. The `[dev]` install already includes what demo mode needs. The same four accounts are checked by `cloudsentry/backend/tests/integration/test_multi_account.py`.

## Project layout

| Path | Contents |
|---|---|
| `cloudsentry/` | **The tool itself** |
| `cloudsentry/backend/` | API, collectors, checks, catalogue, risk rules, reports, evaluation tools, and the automated test suite (`tests/`) |
| `cloudsentry/cloudsentry-sme/` | React dashboard |
| `cloudsentry/branding/` | Logo files, `tokens.css` (the colour, type, spacing and motion tokens shared by the dashboard, the demo page and the videos) and the self-hosted OFL fonts |
| `cloudsentry/scripts/sandbox/` | Seed and teardown scripts, and the ground truth for evaluation |
| `cloudsentry-demo/` | **Standalone project landing page** (`index.html`). Its sample dashboard is illustrative, not real scan data. It opens from disk with no build step; it uses `assets/` (local GSAP, Lenis, page scripts and the generated `catalogue.js`) and `../cloudsentry/branding/`. |
| `cloudsentry-demo/scripts/` | `build_demo_catalogue.py` and `prerender.js` (run both after changing `checks.yaml` or `frameworks.yaml`), and `build-demo-site.sh`, which builds `cloudsentry-demo/site/` for GitHub Pages |
| `docs/` | Requirements, design, phase reports, evaluation, user guide, technical audit ([11](docs/11-technical-audit.md)), figures and results. `docs/report/` holds the FYP2 report and slides (kept locally, not committed). |
| `video/` | `storyboard/` (storyboard film), `ad/` (promo ad), `demo-film/` (product demo film) |

## Project status

| Area | Status |
|---|---|
| Implementation (Phases 1–6) | Complete, apart from the deviations recorded in the phase documents |
| Automated tests | 287 passing (2026-12-08), including a four-account test ([12](docs/12-multi-account-user-testing.md)), demo mode and scan comparison; 89% statement coverage (2026-12-06) |
| Real AWS | IAM and bucket listing verified. EC2, VPC, RDS and CloudTrail verified on an emulator only, because an organization policy blocked them in the account tested. |
| **Accuracy evaluation** | **Not yet run.** It needs a sandbox AWS account: see the [procedure](docs/09-phase7-integration-and-testing.md#5-accuracy-evaluation-procedure-to-be-run-by-the-project-owner). |
| **Usability evaluation** | **Not yet run** |

## Documentation

Start with [docs/README.md](docs/README.md).
