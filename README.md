<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="cloudsentry/branding/cloudsentry-logo-dark.svg" />
    <img src="cloudsentry/branding/cloudsentry-logo-light.svg" alt="CloudSentry" width="360" />
  </picture>
</p>

<h3 align="center">Know what’s exposed in your AWS account before anyone else does.</h3>

<p align="center">
  A self-hosted, <b>read-only</b> security posture tool for small and medium enterprises.<br />
  It finds misconfigurations, ranks them by severity, maps them to CIS, NIST CSF and ISO/IEC 27001, and explains how to fix each one.
</p>

<p align="center">
  <a href="https://cloudsentry.ahmdanial.online"><b>Live demo</b></a> ·
  <a href="#quick-start">Quick start</a> ·
  <a href="#demo-mode">Demo mode</a> ·
  <a href="docs/user-guide.md">User guide</a> ·
  <a href="docs/README.md">Docs</a>
</p>

<p align="center">
  <img alt="32 checks" src="https://img.shields.io/badge/checks-32-141413" />
  <img alt="AWS read-only" src="https://img.shields.io/badge/AWS-read--only-2b3fd1" />
  <img alt="Frameworks: CIS, NIST CSF, ISO 27001" src="https://img.shields.io/badge/frameworks-CIS%20%C2%B7%20NIST%20CSF%20%C2%B7%20ISO%2027001-45443f" />
  <img alt="Python 3.11+" src="https://img.shields.io/badge/python-3.11%2B-45443f" />
  <img alt="React 19" src="https://img.shields.io/badge/react-19-45443f" />
</p>

<p align="center">
  <img src="docs/figures/figure-5-1-dashboard-overview.png" alt="CloudSentry dashboard: posture score, findings by severity and framework coverage" width="900" />
</p>

> [!IMPORTANT]
> Framework mappings are **technical indicators, not a certification or an audit**. Many controls are about people and process, which no scan can see. See [the limitations](docs/10-final-evaluation.md#7-limitations).

---

## Why CloudSentry

Amazon secures the cloud itself; what you configure inside it is yours. Large companies have teams watching those settings. A ten-person business usually doesn’t. CloudSentry gives that business a clear, prioritised list of what’s exposed and how to fix it, without handing anyone write access to the account.

## What it does

| | |
|---|---|
| 🔍 **32 automated checks** | Across IAM, S3, EC2 (security groups, NACLs, flow logs, IMDS, EBS), CloudTrail, RDS and KMS |
| 🎯 **Severity you can act on** | Critical, High, Medium or Low, from documented rules, plus a posture score you can track over time |
| 🧭 **Framework mapping** | CIS AWS Foundations v3.0.0, NIST CSF 2.0 and ISO/IEC 27001:2022, with a per-framework score (passed ÷ (passed + failed) mapped controls) |
| 🛠️ **Plain-language fixes** | Why each finding matters and how to fix it, with console steps and CLI templates |
| 📊 **Dashboard** | Score, trend, filters, control coverage and recorded risk acceptance |
| 🔁 **Scan comparison** | New issues, fixed issues, and score and compliance changes since the previous scan |
| 📄 **Reports** | A PDF assessment report (executive summary, severity, compliance breakdown, findings, remediation) and an HTML view |

## Safe by design

- **Read-only, enforced in code.** Every AWS call passes a guard that blocks anything that isn’t a read operation, even if the profile itself could write.
- **No credential handling.** You pick a local AWS profile by name; the AWS SDK resolves the keys, and CloudSentry never sees or stores them.
- **No automatic remediation.** CloudSentry explains each fix. You decide and apply it.
- **`ERROR` is never `PASS`.** A check that can’t run (access denied, throttling, a disabled region) is reported as `ERROR` with the cause, and left out of the score.
- **Local only.** The API binds to `127.0.0.1` and validates the `Host` header and CORS origin.

## Quick start

You need Python 3.11 or later, Node.js, and a local AWS profile with the `SecurityAudit` and `ViewOnlyAccess` managed policies. The [user guide](docs/user-guide.md) walks through creating one.

**1. Get the code**

```bash
git clone https://github.com/ahmdanial/cloudsentry.git
cd cloudsentry
```

**2. Start the API** (Windows paths shown)

```bash
cd cloudsentry/backend
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install -e ".[dev]"
.venv\Scripts\python.exe -m cloudsentry
```

**3. Start the dashboard** (in a second terminal, from the repository root)

```bash
cd cloudsentry/cloudsentry-sme
npm install
npm run dev
```

**4. Scan.** Open <http://127.0.0.1:5173>, pick your profile and regions, and run a scan.

## Demo mode

No AWS account? Demo mode runs CloudSentry against **four simulated AWS accounts**, emulated in-process with moto. No real AWS account is contacted, no profile is needed and there’s no cost. The UI shows a **Demo mode** banner, and every report is marked **DEMO DATA**.

```bash
cd cloudsentry/backend
.venv\Scripts\python.exe -m pip install -e ".[demo]"
.venv\Scripts\python.exe -m cloudsentry --demo
```

Start the dashboard as usual, then pick a profile on the Connect page with the region `us-east-1`:

| Profile | Simulated business | What you’ll see |
|---|---|---|
| `demo-retail-shop` | Retail shop | 6 failed checks (2 Critical, 4 High): public S3 bucket, user without MFA, SSH open, no CloudTrail. Posture 79.8 |
| `demo-dental-clinic` | Dental clinic | 3 failed (2 High, 1 Medium): SSH and RDP open, KMS rotation off. Posture 92.9 |
| `demo-accounting-firm` | Accounting firm | 0 failed: every check passes. Posture 100 |
| `demo-tech-startup` | Tech startup | 3 failed (2 High, 1 Medium): user without MFA, RDP open, KMS rotation off. Posture 92.9 |

Demo data lives in a new temporary folder and starts fresh every time. The `[dev]` install already includes what demo mode needs.

## Repository layout

```text
cloudsentry/              The tool itself
├── backend/              API, collectors, checks, catalogue, risk rules, reports, evaluation tools, tests/
├── cloudsentry-sme/      React dashboard
├── branding/             Logos, tokens.css (shared design tokens) and self-hosted OFL fonts
└── scripts/sandbox/      Seed and teardown scripts, and the ground truth for evaluation
cloudsentry-demo/         Landing page (index.html), published at cloudsentry.ahmdanial.online
├── assets/               Local GSAP and Lenis, page scripts, generated catalogue.js
└── scripts/              build_demo_catalogue.py, prerender.js, build-demo-site.sh
docs/                     Requirements, design, phase reports, evaluation, user guide, figures
```

Check definitions live in [`checks.yaml`](cloudsentry/backend/cloudsentry/catalogue/checks.yaml), the source of truth. After editing it or `frameworks.yaml`, run `cloudsentry-demo/scripts/build_demo_catalogue.py` and then `node cloudsentry-demo/scripts/prerender.js` to refresh the landing page.

## Documentation

| | |
|---|---|
| [User guide](docs/user-guide.md) | Setting up a read-only profile, scanning, reading results |
| [Check catalogue](docs/02-check-catalogue.md) | Every check, its severity and its framework mappings |
| [Final evaluation](docs/10-final-evaluation.md) | Evaluation and limitations |
| [Docs index](docs/README.md) | Requirements, architecture, phase reports and the technical audit |

## About

CloudSentry is a Final Year Project for the Bachelor of Computer Science (Cybersecurity) at Universiti Tenaga Nasional (UNITEN), by Ahmad Danial bin Mohd Ezam. It’s a research prototype, not a commercial service: use it alongside, not instead of, professional security advice.
