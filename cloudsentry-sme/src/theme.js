// Shared constants and helpers. Colours, type, spacing and motion are CSS
// variables in branding/tokens.css.
export const SEVERITIES = ["Critical", "High", "Medium", "Low"];
export const SEV_ORDER = { Critical: 0, High: 1, Medium: 2, Low: 3 };
export const SEV_COLOR = {
  Critical: "var(--sev-critical)", High: "var(--sev-high)", Medium: "var(--sev-medium)", Low: "var(--sev-low)",
};

export const STATUS_LABEL = { PASS: "PASS", FAIL: "FAIL", ERROR: "ERROR", NOT_APPLICABLE: "N/A" };

// Compliance control states, rendered with data-control in CSS.
export const CONTROL_STATES = ["Failed", "Incomplete", "Passed", "Not applicable", "Not assessed"];

// Score bands: >= 70 good, >= 45 fair, else poor. Same thresholds as before.
export const scoreBand = (v) => (v == null ? "none" : v >= 70 ? "good" : v >= 45 ? "fair" : "poor");
export const scoreColor = (v) => ({
  none: "var(--paper-3)", good: "var(--st-pass)", fair: "var(--sev-medium)", poor: "var(--sev-critical)",
})[scoreBand(v)];

export const FRAMEWORK_SHORT = { "CIS_AWS_3.0.0": "CIS", "NIST_CSF_2.0": "NIST", "ISO27001_2022": "ISO" };

export const fmtDate = (iso) => (iso ? new Date(iso.endsWith("Z") || iso.includes("+") ? iso : `${iso}Z`).toLocaleString() : "–");
