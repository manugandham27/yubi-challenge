import type {
  AuditDecision,
  ChainVerification,
  DashboardSummary,
  PolicyCatalogResponse,
  ReplayResponse,
} from "./types";

const BASE = "";

async function requestJson<T>(url: string, init?: RequestInit): Promise<T> {
  const res = await fetch(`${BASE}${url}`, {
    headers: { "Content-Type": "application/json" },
    ...init,
  });
  if (!res.ok) {
    const text = await res.text();
    throw new Error(`HTTP ${res.status}: ${text}`);
  }
  return res.json() as Promise<T>;
}

export function fetchSummary(dataOrigin?: string): Promise<DashboardSummary> {
  const qs = dataOrigin ? `?data_origin=${encodeURIComponent(dataOrigin)}` : "";
  return requestJson<DashboardSummary>(`/api/v1/dashboard/summary${qs}`);
}

export function fetchAudits(params: {
  page: number;
  pageSize: number;
  outcome?: string;
  severity?: string;
  dataOrigin?: string;
  search?: string;
}): Promise<{ items: AuditDecision[]; total: number; page: number; page_size: number }> {
  const qs = new URLSearchParams({
    page: String(params.page),
    page_size: String(params.pageSize),
  });
  if (params.outcome) qs.set("outcome", params.outcome);
  if (params.severity) qs.set("severity", params.severity);
  if (params.dataOrigin) qs.set("data_origin", params.dataOrigin);
  if (params.search) qs.set("search", params.search);
  return requestJson(`/api/v1/audits?${qs.toString()}`);
}

export function verifyAuditChain(): Promise<ChainVerification> {
  return requestJson<ChainVerification>("/api/v1/audits/verify-chain");
}

export function replayAudit(auditId: string): Promise<ReplayResponse> {
  return requestJson<ReplayResponse>(`/api/v1/audits/${encodeURIComponent(auditId)}/replay`, {
    method: "POST",
  });
}

export function fetchPolicies(): Promise<PolicyCatalogResponse> {
  return requestJson<PolicyCatalogResponse>("/api/v1/policies");
}

export function submitConversation(payload: {
  conversation_id: string;
  agent_id: string;
  timestamp: string;
  policy_profile: string;
  messages: { role: string; content: string }[];
  data_origin: "live";
}): Promise<{ decision: AuditDecision; deduplicated: boolean }> {
  return requestJson("/api/v1/conversations", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}
