// Thin client for the CloudSentry backend API (proxied at /api by Vite).
// The frontend never handles AWS credentials: it only sends a profile *name*.

export class ApiError extends Error {
  constructor(message, status) {
    super(message);
    this.status = status;
  }
}

function describe(detail) {
  if (!detail) return null;
  if (typeof detail === "string") return detail;
  // FastAPI validation errors: [{ loc, msg, ... }]
  if (Array.isArray(detail)) return detail.map(d => `${(d.loc || []).slice(1).join(".")}: ${d.msg}`).join("; ");
  return JSON.stringify(detail);
}

async function request(path, { method = "GET", body } = {}) {
  let res;
  try {
    res = await fetch(`/api${path}`, {
      method,
      headers: body ? { "Content-Type": "application/json" } : undefined,
      body: body ? JSON.stringify(body) : undefined,
    });
  } catch {
    throw new ApiError("Cannot reach the CloudSentry backend. Start it with: python -m cloudsentry", 0);
  }
  if (res.status === 204) return null;
  const data = await res.json().catch(() => null);
  if (!res.ok) {
    const message = res.status >= 500 && !data
      ? "Cannot reach the CloudSentry backend. Start it with: python -m cloudsentry"
      : describe(data?.detail) || `Request failed (HTTP ${res.status})`;
    throw new ApiError(message, res.status);
  }
  return data;
}

export const api = {
  health: () => request("/health"),
  profiles: () => request("/profiles"),
  regions: () => request("/regions"),
  checks: () => request("/checks"),

  accounts: () => request("/accounts"),
  createAccount: (body) => request("/accounts", { method: "POST", body }),
  deleteAccount: (id) => request(`/accounts/${id}`, { method: "DELETE" }),

  startScan: (accountId, regions) => request("/scans", { method: "POST", body: { account_id: accountId, regions } }),
  scans: (accountId) => request(`/scans?account_id=${encodeURIComponent(accountId)}`),
  scan: (id) => request(`/scans/${id}`),
  results: (id) => request(`/scans/${id}/results?limit=2000`),
  summary: (id) => request(`/scans/${id}/summary`),
  compliance: (id) => request(`/scans/${id}/compliance`),
  errors: (id) => request(`/scans/${id}/errors`),
  comparison: (id) => request(`/scans/${id}/comparison`),

  acceptances: (accountId) => request(`/risk-acceptances?account_id=${encodeURIComponent(accountId)}`),
  acceptRisk: (body) => request("/risk-acceptances", { method: "POST", body }),
  revokeRisk: (id) => request(`/risk-acceptances/${id}`, { method: "DELETE" }),

  reportPreviewUrl: (scanId) => `/api/scans/${scanId}/report`,
  pdfReport: async (scanId) => {
    let res;
    try {
      res = await fetch(`/api/scans/${scanId}/report.pdf`);
    } catch {
      throw new ApiError("Cannot reach the CloudSentry backend. Start it with: python -m cloudsentry", 0);
    }
    if (!res.ok) {
      const data = await res.json().catch(() => null);
      throw new ApiError(describe(data?.detail) || `Request failed (HTTP ${res.status})`, res.status);
    }
    return res.blob();
  },
};

export const FINISHED = new Set(["completed", "partial", "failed"]);
