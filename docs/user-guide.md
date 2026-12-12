# CloudSentry User Guide

CloudSentry checks your AWS account for common security misconfigurations and tells you how to fix them. It only reads your settings and never changes anything in AWS.

## What you need

- A Windows, macOS or Linux computer. (Only Windows has been tested so far.)
- Python 3.11–3.13, Node.js 20 or later, and the AWS CLI v2
- Permission to create a read-only identity in your AWS account

## 1. Create a read-only identity

In your AWS account, create an identity with **only** these two AWS managed policies:

- `SecurityAudit`
- `ViewOnlyAccess`

IAM Identity Center is best because its credentials expire on their own. An IAM user with an access key also works.

**Don't scan with an administrator identity.** CloudSentry blocks changes in its own code, but a read-only identity protects you even if something else goes wrong.

## 2. Set up a local AWS profile

With IAM Identity Center:

```bash
aws configure sso --profile cloudsentry
```

Or with an access key (the AWS CLI stores it on your computer, not CloudSentry):

```bash
aws configure --profile cloudsentry
```

Check that it works:

```bash
aws sts get-caller-identity --profile cloudsentry
```

## 3. Install CloudSentry

Backend, from the `cloudsentry/backend` folder:

```bash
py -3.13 -m venv .venv
```

```bash
.venv\Scripts\python.exe -m pip install -e .
```

Frontend, from the `cloudsentry/cloudsentry-sme` folder:

```bash
npm install
```

## 4. Start CloudSentry

In one terminal, from `cloudsentry/backend`:

```bash
.venv\Scripts\python.exe -m cloudsentry
```

In a second terminal, from `cloudsentry/cloudsentry-sme`:

```bash
npm run dev
```

Open **http://127.0.0.1:5173**.

## 5. Run a scan

1. Enter a name for the account, choose your profile, and add the regions you use.
2. Click **Verify & add account**. CloudSentry confirms the account and starts scanning.
3. When the scan finishes, the dashboard opens.

To scan again later, click **← Accounts**, then **Scan now**.

## 6. Read the results

### Overview

- **Posture score:** a guide for tracking your own progress over time. Higher is better. It is **not** a compliance percentage, and you can't compare it with other tools.
- **Open findings:** failed checks by severity. Start with Critical.
- **Priority findings:** the most serious issues to fix first.
- **Since last scan:** compares this scan with the account's previous finished scan. It shows the change in posture and compliance scores, **new issues** (failing now, not before) and **fixed issues** (failed before, **pass** now). Click a new issue to open its details. A finding that failed before but now shows ERROR, or is no longer reported (the resource was deleted or its region wasn't scanned), is listed separately and is **not** counted as fixed. On an account's first scan this section is empty until you scan again.

To check your fixes: fix issues in the AWS console, then press **Scan now** for the account and read **Since last scan**. CloudSentry never makes the changes itself.

| Severity | Meaning | Suggested response |
|---|---|---|
| Critical | Directly exploitable, or could give away the whole account | Fix today |
| High | Easy to exploit with serious impact | Fix this week |
| Medium | Weakens your defences | Plan a fix |
| Low | Good practice gap | Fix when convenient |

These timeframes are suggestions, so adjust them to your situation.

### Findings

Click a result to see what was found, why it matters, how to fix it and the evidence CloudSentry evaluated. The search box accepts resources, regions, check IDs and framework controls such as `CIS 2.1.4`.

| Status | Meaning |
|---|---|
| FAIL | The setting doesn't meet the check |
| PASS | The setting meets the check |
| ERROR | CloudSentry couldn't check it. **This doesn't mean it's safe.** |
| N/A | There was nothing to check, such as no databases |

Before running a fix, read it and test it somewhere safe if you can. Some changes can interrupt running systems. CloudSentry only recommends fixes and never applies them.

**Accept risk:** if you've decided not to fix a finding, record why. It stays listed as failed and in reports, but it's left out of the *adjusted* score.

### Compliance

This shows how your settings line up with selected controls from CIS, NIST CSF and ISO/IEC 27001.

**This is not a certification or an audit.** "Passed" means CloudSentry's technical checks found no failure for that control. Most controls also involve policies and procedures that a scan can't see. "Not assessed" means CloudSentry doesn't check that control.

### Scan errors

This lists anything CloudSentry couldn't read, why, and what to do.

| Cause | What to do |
|---|---|
| Blocked by organization policy (SCP) | Your AWS Organization forbids this call. Adding permissions won't help. Ask your organization administrator, or scan an account or region that's allowed. |
| Missing read permission | Attach `SecurityAudit` and `ViewOnlyAccess` to your identity |
| Credentials invalid or region disabled | Sign in again (`aws sso login --profile cloudsentry`), or remove a region your account doesn't use |
| Region or service not enabled | Enable it, or remove the region from the scan |

If errors affect many checks, your score covers only part of the account.

### Reports

**Download PDF report** saves a PDF assessment report: executive summary (including **changes since the previous scan**: score changes and the new and fixed findings), severity classification, compliance score breakdown, findings summary and remediation recommendations. The AWS account ID is redacted in the PDF. **HTML report** opens the same report in the browser.

Reports describe weaknesses in your account, so **treat them as confidential**.

### Demo mode

To try CloudSentry without an AWS account, start the backend with `python -m cloudsentry --demo` (see the main README). A **Demo mode** banner appears at the top of every page. The profiles are simulated businesses (`demo-retail-shop`, `demo-dental-clinic`, `demo-accounting-firm`, `demo-tech-startup`), and only the region `us-east-1` is available. Reports from demo mode are marked **DEMO DATA**. Don't present them as results from a real account.

## 7. Keeping your data safe

- Scan results and reports are stored only on your computer, in `.cloudsentry` in your home folder. Use full-disk encryption if you can.
- CloudSentry only accepts connections from your own computer. Don't expose it to a network.
- To remove an account's stored results, use the **✕** button next to it. This doesn't change anything in AWS.

## 8. Troubleshooting

| Problem | Solution |
|---|---|
| "Cannot reach the CloudSentry backend" | Start the backend (section 4) |
| "No AWS profiles were found" | Create a profile (section 2), then reload the page |
| "Could not verify AWS identity" | Your credentials are missing or expired. For SSO, run `aws sso login --profile <name>`. |
| "now resolves to account…" | The profile now points to a different account. Add it as a new account. |
| A scan looks stuck on one step | Connection retries can take a minute or more. If it never finishes, check your network and look at the backend terminal. |

## What CloudSentry doesn't do

- It doesn't monitor continuously. It only knows what was true when you last scanned.
- It doesn't find software vulnerabilities, malware or attackers.
- It doesn't check every possible setting. A clean result means these 32 checks passed, not that your account is completely secure.
- It doesn't work with Azure or Google Cloud.
