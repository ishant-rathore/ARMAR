// Typed API client for the ARMAR backend (including scoped demo RBAC tokens).

export const API_URL = process.env.NEXT_PUBLIC_API_URL ?? "http://127.0.0.1:8000";
export const WS_URL = `${API_URL.replace(/^http/, "ws")}/ws/incidents`;

const TOKEN_STORAGE_KEY = "armar_auth_token";
const USER_STORAGE_KEY = "armar_auth_user";

export type AuthUser = {
  user_id: string;
  role: "viewer" | "analyst" | "approver" | "admin";
  display_name: string;
  permissions: string[];
};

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
  confidence_label?: string;
  coverage?: number;
  policy_version?: string;
  unknown_factors?: string[];
  breakdown: RiskFactor[];
  method: string;
};

export type TraceEntry = {
  agent: string;
  action: string;
  summary: string;
  timestamp: string;
  status?: string;
  duration_ms?: number | null;
  started_at?: string | null;
};

export type AiAnalysis = {
  provider: string;
  model: string;
  status: "completed" | "unavailable" | "error" | string;
  key_source?: string;
  schema_validated?: boolean;
  started_at?: string;
  completed_at?: string;
  duration_ms?: number;
  reason?: string | null;
  output?: {
    attack_classification: string;
    deception_notes?: string;
    mitre_techniques: string[];
    timeline_explanation: string;
    risk_assessment: string;
    defensive_recommendations: string[];
    incident_report_summary: string;
    confidence: string;
  } | null;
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

export type RawEvent = {
  event_id?: string;
  timestamp?: string;
  event_type?: string;
  source?: string;
  source_ip?: string | null;
  user?: string | null;
  asset?: string;
  source_mode?: string;
  provenance_ref?: string;
  detail?: Record<string, unknown>;
  incident_id?: string;
  incident_title?: string;
  incident_severity?: string | null;
  is_decoy?: boolean;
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
  decided_role?: string;
  case_version?: number;
  note?: string | null;
  executed_actions: unknown[];
  simulated_actions?: unknown[];
  note_execution?: string;
};

export type IncidentNote = {
  note_id: string;
  timestamp: string;
  actor_id: string;
  actor_role: string;
  category: string;
  note: string;
};

export type IncidentListItem = {
  id: string;
  title: string;
  source: string;
  source_mode?: string;
  status: string;
  case_version?: number;
  created_at: string;
  updated_at?: string | null;
  risk_score: number | null;
  risk_severity: string | null;
  approval_status: string;
};

export type IncidentDetail = IncidentListItem & {
  requires_approval: boolean;
  dismiss_reason?: string | null;
  raw_events?: RawEvent[];
  detections: {
    summary?: string;
    event_count?: number;
    auth_failure_count?: number;
    assets?: string[];
    source_ips?: string[];
    suspicious_patterns?: { pattern: string; count: number; event_types: string[] }[];
  };
  deception: {
    summary?: string;
    interaction_count?: number;
    successful_logins?: number;
    data_access_events?: number;
    decoy_resources?: string[];
    interactions?: DeceptionInteraction[];
  };
  investigation: {
    summary?: string;
    ai_analysis?: AiAnalysis;
    source_ips?: string[];
    potential_impact?: number;
    impact_reasons?: string[];
    timeline?: { step: number; timestamp: string; event_type: string; asset?: string; source_ip?: string; user?: string; description: string }[];
    techniques?: { technique_id: string; name: string; evidence_count: number; basis?: string; first_seen?: string }[];
  };
  intelligence: {
    summary?: string;
    malicious_indicator_count?: number;
    asset_criticality?: { level: string; value: number; assets?: Record<string, string> };
    indicators?: { value: string; verdict: string; label?: string; source?: string; confidence?: string }[];
  };
  risk: RiskScore;
  response: {
    recommended_actions: RecommendedAction[];
    executed_actions: unknown[];
    simulated_actions?: SimulatedAction[];
    approval_policy?: string;
    note?: string;
    approval?: ApprovalRecord | null;
  };
  report: {
    report_id?: string;
    title?: string;
    executive_summary?: string;
    key_findings?: string[];
    limitations?: string[];
    generated_at?: string;
    ai_status?: string;
    ai_analysis?: AiAnalysis;
  };
  trace: TraceEntry[];
  notes?: IncidentNote[];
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

export type SimulatedAction = {
  action_id: string;
  incident_id: string;
  case_version: number;
  action_type: string;
  target: string;
  ttl_seconds: number;
  status: string;
  simulation_only: boolean;
  approved_by: string;
  rationale?: string | null;
  applied_at?: string | null;
  expires_at?: string | null;
  rolled_back_at?: string | null;
  rolled_back_by?: string | null;
};

export type AuditEntry = {
  audit_id: string;
  timestamp: string | null;
  actor_id: string;
  actor_role: string;
  event_type: string;
  incident_id: string | null;
  correlation_id: string;
  outcome: string;
  details: Record<string, unknown>;
};

export type TimeseriesResponse = {
  series: { bucket: string; decoy_diversions: number; production_load: number }[];
  totals: {
    decoy_events: number;
    production_events: number;
    total_events: number;
    deception_ratio_pct: number;
  };
  measured_note: string;
};

export type HealthInfo = {
  status: string;
  service: string;
  environment: string;
  policy_version: string;
  source_mode: string;
  simulation_only: boolean;
  llm_configured: boolean;
  counts: {
    incidents: number;
    audit_entries: number;
    simulated_actions: number;
    quarantined_events: number;
    traps_total: number;
    traps_armed: number;
  };
};

export type PolicyInfo = {
  policy_version: string;
  approval_threshold: number;
  default_action_ttl_seconds: number;
  default_source_mode: string;
  simulation_only: boolean;
  weights: Record<string, number>;
  caps: Record<string, number>;
  severity_bands: Record<string, string>;
  allowlisted_actions: string[];
};

export type AssistantResponse = {
  provider: string;
  mode_label: string;
  incident_id: string | null;
  reply: string;
  evidence_refs: string[];
  facts: string[];
  unknowns: string[];
};

export type DemoRole = {
  username: string;
  role: string;
  display_name: string;
  hint_passcode: string;
};

export type ApprovalDecision = "approve" | "reject";

export function getStoredToken(): string | null {
  if (typeof window === "undefined") return null;
  return window.localStorage.getItem(TOKEN_STORAGE_KEY);
}

export function getStoredUser(): AuthUser | null {
  if (typeof window === "undefined") return null;
  try {
    const raw = window.localStorage.getItem(USER_STORAGE_KEY);
    return raw ? (JSON.parse(raw) as AuthUser) : null;
  } catch {
    return null;
  }
}

export function saveAuthSession(token: string, user: AuthUser): void {
  window.localStorage.setItem(TOKEN_STORAGE_KEY, token);
  window.localStorage.setItem(USER_STORAGE_KEY, JSON.stringify(user));
}

export function clearAuthSession(): void {
  window.localStorage.removeItem(TOKEN_STORAGE_KEY);
  window.localStorage.removeItem(USER_STORAGE_KEY);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const token = getStoredToken();
  const headers: Record<string, string> = {
    ...(init?.headers as Record<string, string> | undefined),
  };
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  const response = await fetch(`${API_URL}${path}`, { ...init, headers });
  if (!response.ok) {
    let detail = `API error ${response.status} on ${path}`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (errBody.detail) detail = errBody.detail;
    } catch {
      // keep default message
    }
    const err = new Error(detail) as Error & { status?: number };
    err.status = response.status;
    throw err;
  }
  return (await response.json()) as T;
}

export function fetchHealth(): Promise<HealthInfo> {
  return request<HealthInfo>("/api/health");
}

export function fetchPolicy(): Promise<PolicyInfo> {
  return request<PolicyInfo>("/api/policy");
}

export function fetchDemoRoles(): Promise<{ warning: string; roles: DemoRole[] }> {
  return request<{ warning: string; roles: DemoRole[] }>("/api/auth/demo-roles");
}

export async function loginDemo(username: string, passcode: string): Promise<{ access_token: string; user: AuthUser }> {
  const data = await request<{ access_token: string; user: AuthUser }>("/api/auth/login", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ username, passcode }),
  });
  saveAuthSession(data.access_token, data.user);
  return data;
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

export function replayBenignControl(): Promise<IncidentDetail> {
  return request<IncidentDetail>("/api/incidents/replay-benign", { method: "POST" });
}

export function fetchDecoys(): Promise<{ traps: DecoyTrap[] }> {
  return request<{ traps: DecoyTrap[] }>("/api/decoys");
}

export function fetchTimeseries(): Promise<TimeseriesResponse> {
  return request<TimeseriesResponse>("/api/metrics/timeseries");
}

export function fetchEvents(params: { q?: string; decoy_only?: boolean } = {}): Promise<{ events: RawEvent[]; total: number }> {
  const sp = new URLSearchParams();
  if (params.q) sp.set("q", params.q);
  if (params.decoy_only) sp.set("decoy_only", "true");
  const qs = sp.toString();
  return request<{ events: RawEvent[]; total: number }>(`/api/events${qs ? `?${qs}` : ""}`);
}

export function fetchAudit(params: { event_type?: string; actor_id?: string } = {}): Promise<{ entries: AuditEntry[]; count: number }> {
  const sp = new URLSearchParams();
  if (params.event_type) sp.set("event_type", params.event_type);
  if (params.actor_id) sp.set("actor_id", params.actor_id);
  const qs = sp.toString();
  return request<{ entries: AuditEntry[]; count: number }>(`/api/audit${qs ? `?${qs}` : ""}`);
}

export function fetchActions(): Promise<{ actions: SimulatedAction[]; count: number; simulation_only: boolean }> {
  return request<{ actions: SimulatedAction[]; count: number; simulation_only: boolean }>("/api/actions");
}

export function rollbackAction(actionId: string): Promise<SimulatedAction> {
  return request<SimulatedAction>(`/api/actions/${actionId}/rollback`, { method: "POST" });
}

export function fetchQuarantine(): Promise<{ count: number; items: { quarantine_id: string; received_at: string; reason: string; source: string; payload_preview: string }[] }> {
  return request("/api/quarantine");
}

export function postApproval(
  id: string,
  decision: ApprovalDecision,
  opts?: { note?: string; case_version?: number; ttl_seconds?: number },
): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/api/incidents/${id}/approval`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ decision, ...opts }),
  });
}

export function postIncidentNote(
  id: string,
  note: string,
  category: "review" | "correction" | "dismissal" | "observation",
): Promise<IncidentDetail> {
  return request<IncidentDetail>(`/api/incidents/${id}/notes`, {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ note, category }),
  });
}

export function fetchIncidentReport(id: string): Promise<{ incident_id: string; markdown: string; source_mode: string }> {
  return request(`/api/incidents/${id}/report`);
}

export function chatAssistant(message: string, incidentId?: string | null): Promise<AssistantResponse> {
  return request<AssistantResponse>("/api/assistant/chat", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ message, incident_id: incidentId ?? undefined }),
  });
}

export function resetDemoState(): Promise<{ ok: boolean; incidents_deleted: number; audit_preserved: boolean }> {
  return request("/api/admin/reset", { method: "POST" });
}

// --- Module B: Connected Websites ---
export type ConnectedWebsite = {
  site_id: string;
  name: string;
  url: string;
  asset_id: string;
  env_type: string;
  monitoring_enabled: boolean;
  status: string;
  detected_threats: number;
  last_checked_at: string | null;
  last_heartbeat_at: string | null;
  last_error: string | null;
  has_credentials: boolean;
};

export function fetchWebsites(): Promise<{ websites: ConnectedWebsite[]; count: number }> {
  return request("/api/websites");
}

export function addWebsite(payload: {
  name: string;
  url: string;
  env_type: string;
  monitoring_enabled?: boolean;
  auth_token?: string;
}): Promise<ConnectedWebsite> {
  return request("/api/websites", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function verifyWebsite(siteId: string): Promise<ConnectedWebsite> {
  return request(`/api/websites/${siteId}/verify`, { method: "POST" });
}

export function toggleWebsiteMonitoring(siteId: string, monitoring_enabled: boolean): Promise<ConnectedWebsite> {
  return request(`/api/websites/${siteId}`, {
    method: "PATCH",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ monitoring_enabled }),
  });
}

export function deleteWebsite(siteId: string): Promise<{ ok: boolean }> {
  return request(`/api/websites/${siteId}`, { method: "DELETE" });
}

// --- Module E: Gemini API Configuration ---
export type AIConfigStatus = {
  provider: string;
  model: string;
  available_models: string[];
  has_key: boolean;
  key_source: string;
  key_masked: string;
  connection_status: string;
  last_test_error: string | null;
  last_connected_at: string | null;
  updated_at: string | null;
};

export function fetchAiConfig(): Promise<AIConfigStatus> {
  return request("/api/settings/ai");
}

export function saveAiConfig(payload: { api_key?: string; model?: string }): Promise<AIConfigStatus> {
  return request("/api/settings/ai", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function testAiConfig(payload?: { api_key?: string; model?: string }): Promise<{ ok: boolean; status: string; model?: string; reply_preview?: string; error?: string }> {
  return request("/api/settings/ai/test", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload ?? {}),
  });
}

export function removeAiKey(): Promise<AIConfigStatus> {
  return request("/api/settings/ai", { method: "DELETE" });
}

// --- Module F: Authorized Red Team / Detection Verification Lab ---
export type DetectionTestSpec = {
  test_id: string;
  name: string;
  owasp: string;
  endpoint: string;
  expected_event: string;
  description: string;
};

export type DetectionTestRun = {
  run_id: string;
  test_id: string;
  test_name: string;
  target_url: string;
  endpoint: string;
  http_status: number | null;
  detection_status: "DETECTED" | "BLOCKED" | "MISSED" | "ERROR";
  incident_id: string | null;
  risk_score: number | null;
  defense_action: string | null;
  evidence_summary: string;
  duration_ms: number;
  executed_at: string | null;
};

export function fetchDetectionTests(): Promise<{ allowed_targets: string[]; tests: DetectionTestSpec[] }> {
  return request("/api/detection-lab/tests");
}

export function fetchDetectionRuns(): Promise<{ runs: DetectionTestRun[]; summary: { total: number; detected: number; blocked: number; missed: number; errors: number } }> {
  return request("/api/detection-lab/runs");
}

export function runDetectionTest(test_id: string, target_url = "http://localhost:3001"): Promise<DetectionTestRun> {
  return request("/api/detection-lab/run", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ test_id, target_url }),
  });
}

// --- Module H: Learning & Feedback ---
export type FeedbackEntry = {
  feedback_id: string;
  incident_id: string;
  label: string;
  note: string;
  actor_id: string;
  created_at: string | null;
};

export type RuleProposal = {
  proposal_id: string;
  version: string;
  description: string;
  auth_failure_threshold: number;
  approval_threshold: number;
  status: string;
  proposed_by: string;
  approved_by: string | null;
  eval_summary: string;
  created_at: string | null;
  approved_at: string | null;
};

export function fetchFeedback(): Promise<{ adaptation_type: string; llm_self_training: boolean; summary: { total: number; true_positive: number; false_positive: number; false_negative: number }; entries: FeedbackEntry[] }> {
  return request("/api/learning/feedback");
}

export function submitFeedback(incident_id: string, label: "true_positive" | "false_positive" | "false_negative", note: string): Promise<{ ok: boolean }> {
  return request("/api/learning/feedback", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify({ incident_id, label, note }),
  });
}

export function fetchRuleProposals(): Promise<{ proposals: RuleProposal[] }> {
  return request("/api/learning/rules");
}

export function proposeRule(payload: { version: string; description: string; auth_failure_threshold: number; approval_threshold: number }): Promise<{ ok: boolean; eval_summary: string }> {
  return request("/api/learning/rules/propose", {
    method: "POST",
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(payload),
  });
}

export function approveRule(proposalId: string): Promise<{ ok: boolean }> {
  return request(`/api/learning/rules/${proposalId}/approve`, { method: "POST" });
}
