// Small typed client for the ARMAR API.

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";
export const WS_URL = `${API_URL.replace(/^http/, "ws")}/ws/incidents`;

export type RiskFactor = {
  factor: string;
  raw: number;
  normalized: number;
  weight: number;
  points: number;
  reason: string;
};

export type RiskScore = {
  score: number;
  severity: string;
  confidence: number;
  breakdown: RiskFactor[];
  method: string;
};

export type TraceEntry = {
  agent: string;
  action: string;
  summary: string;
  timestamp: string;
};

export type RecommendedAction = {
  action: string;
  target: string;
  impact: string;
  description: string;
  reason: string;
  requires_approval: boolean;
  allowed: boolean;
};

export type DeceptionInteraction = {
  timestamp?: string | null;
  event_type?: string | null;
  source?: string | null;
  asset?: string | null;
  source_ip?: string | null;
  user?: string | null;
};

export type ApprovalRecord = {
  decision: string;
  decided_at: string;
  decided_by: string;
  note?: string | null;
  executed_actions: unknown[];
  note_execution?: string;
};

export type IncidentListItem = {
  id: string;
  title: string;
  source: string;
  status: string;
  created_at: string;
  risk_score: number | null;
  risk_severity: string | null;
  approval_status: string;
};

export type IncidentDetail = IncidentListItem & {
  requires_approval: boolean;
  detections: { summary?: string; event_count?: number; auth_failure_count?: number; assets?: string[] };
  deception: {
    summary?: string;
    interaction_count?: number;
    decoy_resources?: string[];
    interactions?: DeceptionInteraction[];
  };
  investigation: {
    summary?: string;
    source_ips?: string[];
    techniques?: { technique_id: string; name: string; evidence_count: number }[];
  };
  intelligence: {
    summary?: string;
    indicators?: { value: string; verdict: string; label?: string }[];
  };
  risk: RiskScore;
  response: {
    recommended_actions: RecommendedAction[];
    executed_actions: unknown[];
    note?: string;
    approval?: ApprovalRecord | null;
  };
  report: { executive_summary?: string };
  trace: TraceEntry[];
  errors: string[];
};

export type DecoyTrap = {
  asset: string;
  name: string;
  url?: string;
  status: string;
  last_seen_at?: string | null;
  engagement: number;
  connections: number;
  absorption: number;
  series: number[];
};

export type ApprovalDecision = "approve" | "reject";

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_URL}${path}`, init);
  if (!response.ok) {
    throw new Error(`API error ${response.status} on ${path}`);
  }
  return (await response.json()) as T;
}

export function fetchIncidents(): Promise<IncidentListItem[]> {
  return request<IncidentListItem[]>("/api/incidents");
}

export function fetchIncident(id: string): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/api/incidents/${id}`);
}

export function simulateIncident(): Promise<IncidentDetail> {
  return request<IncidentDetail>("/api/incidents/simulate", { method: "POST" });
}

export function fetchDecoys(): Promise<{ traps: DecoyTrap[] }> {
  return request<{ traps: DecoyTrap[] }>("/api/decoys");
}

export function postApproval(id: string, decision: ApprovalDecision): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/api/incidents/${id}/approval`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision }),
  });
}
