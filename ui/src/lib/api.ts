import type {
  AuditReport,
  HealthInfo,
  ModelInfo,
  PolicyConfig,
  ReportSummary,
  ScanJob,
  ScanRequest,
} from "./types";

async function fetchJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(url, init);
  if (!res.ok) {
    let detail = `Request failed (${res.status})`;
    try {
      const body = await res.json();
      if (body && typeof body.detail === "string") {
        detail = body.detail;
      }
    } catch {
      // ignore non-json error body
    }
    throw new Error(detail);
  }
  return res.json() as Promise<T>;
}

export const api = {
  health: () => fetchJson<HealthInfo>("/api/health"),
  models: () => fetchJson<ModelInfo[]>("/api/models"),
  policy: () => fetchJson<PolicyConfig>("/api/policy"),
  reports: () => fetchJson<ReportSummary[]>("/api/reports"),
  report: (name: string) =>
    fetchJson<AuditReport>(`/api/reports/${encodeURIComponent(name)}`),
  reportSarifUrl: (name: string) =>
    `/api/reports/${encodeURIComponent(name)}/sarif`,
  scans: () => fetchJson<ScanJob[]>("/api/scans"),
  scan: (jobId: string) =>
    fetchJson<ScanJob>(`/api/scans/${encodeURIComponent(jobId)}`),
  startScan: (payload: ScanRequest) =>
    fetchJson<{ job_id: string }>("/api/scans", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify(payload),
    }),
  scanEventsUrl: (jobId: string) =>
    `/api/scans/${encodeURIComponent(jobId)}/events`,
};
