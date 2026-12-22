"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import AuthModal from "@/components/AuthModal";
import ConnectedSitesPanel from "@/components/ConnectedSitesPanel";
import ProtectWebsiteModal from "@/components/ProtectWebsiteModal";
import { GeminiConfigCard, LearningView, RedTeamLabView } from "@/components/LabModulesViews";
import {
  AssistantPanel,
  FiveAgentGrid,
  LiveAttackFeed,
  ThreatMetricsPanel,
} from "@/components/CommandWidgets";
import DeceptionMap from "@/components/DeceptionMap";
import {
  AgentActivityView,
  ApprovalsView,
  AuditHistoryView,
  HoneypotsView,
  InvestigationView,
  ReportsView,
  RiskAssessmentView,
  SettingsAuthView,
  ThreatMonitoringView,
} from "@/components/SecondaryViews";
import {
  API_URL,
  type ApprovalDecision,
  type AuthUser,
  type ConnectedWebsite,
  type DecoyTrap,
  type HealthInfo,
  type IncidentDetail,
  type PolicyInfo,
  type SimulatedAction,
  type TimeseriesResponse,
  WS_URL,
  fetchActions,
  fetchDecoys,
  fetchHealth,
  fetchIncident,
  fetchIncidents,
  fetchPolicy,
  fetchTimeseries,
  fetchWebsites,
  getStoredUser,
  postApproval,
  replayBenignControl,
  simulateIncident,
} from "@/lib/api";

type ViewId =
  | "command"
  | "monitoring"
  | "investigations"
  | "agents"
  | "honeypots"
  | "redteam"
  | "learning"
  | "risk"
  | "approvals"
  | "reports"
  | "audit"
  | "settings";

const NAV_ITEMS: { id: ViewId; label: string }[] = [
  { id: "command", label: "Command Center" },
  { id: "monitoring", label: "Threat Feed" },
  { id: "investigations", label: "Investigations" },
  { id: "agents", label: "Agents" },
  { id: "honeypots", label: "Honeypots" },
  { id: "redteam", label: "Red Team Lab" },
  { id: "learning", label: "Learning" },
  { id: "risk", label: "Risk Policy" },
  { id: "approvals", label: "Approvals" },
  { id: "reports", label: "Reports" },
  { id: "audit", label: "Audit Log" },
  { id: "settings", label: "Settings" },
];

export default function ArmarCommandCenter() {
  const [view, setView] = useState<ViewId>("command");
  const [details, setDetails] = useState<IncidentDetail[]>([]);
  const [traps, setTraps] = useState<DecoyTrap[]>([]);
  const [actions, setActions] = useState<SimulatedAction[]>([]);
  const [timeseries, setTimeseries] = useState<TimeseriesResponse | null>(null);
  const [health, setHealth] = useState<HealthInfo | null>(null);
  const [policy, setPolicy] = useState<PolicyInfo | null>(null);
  const [websites, setWebsites] = useState<ConnectedWebsite[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [online, setOnline] = useState(false);
  const [busy, setBusy] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [error, setError] = useState<string | null>(null);
  const [notice, setNotice] = useState<string | null>(null);
  const [authUser, setAuthUser] = useState<AuthUser | null>(null);
  const [authOpen, setAuthOpen] = useState(false);
  const [protectOpen, setProtectOpen] = useState(false);

  useEffect(() => {
    setAuthUser(getStoredUser());
  }, []);

  const loadAll = useCallback(async (selectId?: string) => {
    try {
      const [list, trapData, tsData, actData, hData, pData, siteData] = await Promise.all([
        fetchIncidents(),
        fetchDecoys(),
        fetchTimeseries(),
        fetchActions(),
        fetchHealth(),
        fetchPolicy(),
        fetchWebsites(),
      ]);
      const full = await Promise.all(list.slice(0, 15).map((item) => fetchIncident(item.id)));
      setDetails(full);
      setTraps(trapData.traps);
      setTimeseries(tsData);
      setActions(actData.actions);
      setHealth(hData);
      setPolicy(pData);
      setWebsites(siteData.websites);
      setSelectedId((cur) => {
        if (selectId) return selectId;
        if (cur && full.some((i) => i.id === cur)) return cur;
        return full[0]?.id ?? null;
      });
      setOnline(true);
      setError(null);
    } catch {
      setOnline(false);
      setError(`Cannot reach ARMAR API at ${API_URL}. Start the backend server first.`);
    }
  }, []);

  useEffect(() => {
    void loadAll();
    const timer = window.setInterval(() => {
      void loadAll();
    }, 10000);
    return () => window.clearInterval(timer);
  }, [loadAll]);

  useEffect(() => {
    const socket = new WebSocket(WS_URL);
    socket.onmessage = (event) => {
      let selectId: string | undefined;
      try {
        const data = JSON.parse(String(event.data)) as { type?: string; incident_id?: string };
        if (data.type === "incident_created" && data.incident_id) selectId = data.incident_id;
      } catch {
        // ignore non-json
      }
      void loadAll(selectId);
    };
    socket.onerror = () => socket.close();
    return () => socket.close();
  }, [loadAll]);

  const selected = useMemo(
    () => details.find((i) => i.id === selectedId) ?? details[0] ?? null,
    [details, selectedId],
  );

  const pendingIncident = useMemo(
    () => details.find((i) => i.approval_status === "pending") ?? null,
    [details],
  );

  const pendingCount = useMemo(
    () => details.filter((i) => i.approval_status === "pending").length,
    [details],
  );

  const handleSimulate = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const created = await simulateIncident();
      await loadAll(created.id);
      setNotice("Simulated replay incident ingested through 5-agent LangGraph workflow.");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Simulation failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleBenign = async () => {
    setBusy(true);
    setNotice(null);
    try {
      const created = await replayBenignControl();
      await loadAll(created.id);
      setNotice("Benign control fixture replayed (expected Low severity, no approval gate).");
    } catch (e) {
      setError(e instanceof Error ? e.message : "Benign replay failed.");
    } finally {
      setBusy(false);
    }
  };

  const handleDecision = async (id: string, decision: ApprovalDecision, caseVersion?: number) => {
    if (!authUser || !["approver", "admin"].includes(authUser.role)) {
      setAuthOpen(true);
      setNotice("Sign in as 'approver' or 'admin' to authorize or reject containment actions.");
      return;
    }
    setDeciding(true);
    setError(null);
    try {
      await postApproval(id, decision, {
        case_version: caseVersion,
        note: decision === "approve" ? "Authorized via ARMAR command center" : "Dismissed via ARMAR command center",
      });
      await loadAll(id);
      setNotice(
        decision === "approve"
          ? "Approved! Controls enforced on the protected website (403 block / 429 rate limit), logged in audit trail. No host firewall change."
          : "Action rejected and recorded in immutable audit log.",
      );
    } catch (e) {
      setError(e instanceof Error ? e.message : "Approval failed.");
    } finally {
      setDeciding(false);
    }
  };

  const deceptionRatio = timeseries?.totals.deception_ratio_pct ?? 0;
  const activeScore = selected?.risk_score ?? 0;
  const activeSeverity = (selected?.risk_severity ?? "STANDBY").toUpperCase();
  const sourceMode = (selected?.source_mode ?? health?.source_mode ?? "replay").toUpperCase();

  return (
    <div className="flex min-h-screen flex-col pb-20">
      {/* Top Command Header matching uploaded screenshot */}
      <header className="no-print sticky top-0 z-30 border-b border-edge bg-[#04120f]/95 px-4 py-2.5 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-between gap-3">
          {/* Brand */}
          <div className="flex items-center gap-3">
            <div className="flex h-9 w-9 shrink-0 items-center justify-center rounded-lg border border-emerald/70 bg-emerald/15 cmd-glow-emerald">
              <svg viewBox="0 0 24 24" className="h-5 w-5 text-mint" fill="none" stroke="currentColor" strokeWidth="2">
                <path d="M12 3l8 3.5v5.5c0 4.8-3.4 8.2-8 9.5-4.6-1.3-8-4.7-8-9.5V6.5L12 3z" />
                <path d="M9 12l2 2 4-4" strokeLinecap="round" strokeLinejoin="round" />
              </svg>
            </div>
            <div>
              <h1 className="font-display text-sm font-extrabold tracking-[0.08em] text-ice sm:text-base">
                ARMAR — ADVANCED CYBER DECEPTION &amp; ACTIVE DEFENSE
              </h1>
              <p className="font-mono text-[9.5px] tracking-[0.14em] text-fog uppercase">
                HACKOCOLYPSE 3.0 // AUTONOMOUS MULTI-AGENT DECEPTION ECOSYSTEM
              </p>
            </div>
          </div>

          {/* Center Status Pill */}
          <div className="flex flex-wrap items-center gap-2 rounded-lg border border-edge-bright bg-[#061c17] px-3 py-1.5 font-mono text-[10.5px]">
            <span className="flex items-center gap-1.5 text-ice">
              STATUS:{" "}
              <span className={online ? "font-bold text-mint" : "font-bold text-red-bright"}>
                {online ? "ACTIVE" : "OFFLINE"}
              </span>
            </span>
            <span className="text-edge-bright">//</span>
            <span>
              DECEPTION RATIO: <span className="font-bold text-mint">{deceptionRatio}%</span>
            </span>
            <span className="text-edge-bright">//</span>
            <span>
              SITES: <span className="font-bold text-mint">{websites.filter((w) => w.status === "connected").length}/{websites.length}</span>
            </span>
            <span className="text-edge-bright">//</span>
            <span>
              THREAT:{" "}
              <span className={`font-bold ${activeScore >= 80 ? "text-red-bright" : activeScore >= 60 ? "text-amber-bright" : "text-mint"}`}>
                {activeSeverity} ({activeScore}/100)
              </span>
            </span>
            <span
              className={`ml-1 rounded border px-1.5 py-0.5 text-[9px] font-bold ${
                sourceMode === "LIVE_LAB"
                  ? "border-emerald/60 bg-emerald/15 text-mint"
                  : "border-amber/50 bg-amber/15 text-amber-bright"
              }`}
            >
              {sourceMode === "LIVE_LAB" ? "LIVE · REAL ENFORCEMENT" : `${sourceMode} · DEMO`}
            </span>
          </div>

          {/* Right Controls */}
          <div className="flex flex-wrap items-center gap-2">
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleSimulate()}
              className="rounded-lg border border-emerald bg-emerald/20 px-2.5 py-1.5 font-mono text-[10.5px] font-bold text-mint transition-colors hover:bg-emerald/35 disabled:opacity-50"
            >
              {busy ? "Running..." : "Simulate Threat"}
            </button>
            <button
              type="button"
              disabled={busy}
              onClick={() => void handleBenign()}
              className="rounded-lg border border-edge-bright bg-hull/50 px-2.5 py-1.5 font-mono text-[10.5px] text-ice transition-colors hover:border-emerald disabled:opacity-50"
            >
              Benign Control
            </button>
            <button
              type="button"
              onClick={() => setAuthOpen(true)}
              className="rounded-lg border border-edge-bright bg-[#061c17] px-2.5 py-1.5 font-mono text-[10.5px] text-amber-bright hover:border-amber"
            >
              {authUser ? `${authUser.role.toUpperCase()}` : "Sign In"}
            </button>
            <button
              type="button"
              onClick={() => setProtectOpen(true)}
              className="rounded-lg border border-mint/70 bg-[#0d3b2e] px-2.5 py-1.5 font-mono text-[10.5px] font-bold text-mint hover:bg-[#124e3d]"
            >
              🛡 Connect &amp; Protect
            </button>
            <ConnectedSitesPanel
              websites={websites}
              onReload={() => loadAll()}
              authUser={authUser}
              onRequireAuth={() => setAuthOpen(true)}
            />
            <button
              type="button"
              onClick={() => setView("settings")}
              className="rounded-lg border border-edge-bright bg-hull/60 px-2.5 py-1.5 font-mono text-[10.5px] font-bold text-ice hover:border-emerald"
            >
              ⚙ SETTING
            </button>
          </div>
        </div>

        {/* Slim Navigation Bar for all 10 PRD §14 screens */}
        <nav className="mx-auto mt-2 flex max-w-[1600px] items-center gap-1.5 overflow-x-auto pb-0.5">
          {NAV_ITEMS.map((item) => (
            <button
              key={item.id}
              type="button"
              onClick={() => setView(item.id)}
              className={`shrink-0 rounded-md border px-2.5 py-1 font-mono text-[10px] tracking-wider uppercase transition-colors ${
                view === item.id
                  ? "border-emerald bg-emerald/20 font-bold text-mint"
                  : "border-transparent bg-[#061a15]/60 text-fog hover:border-edge hover:text-ice"
              }`}
            >
              {item.label}
              {item.id === "approvals" && pendingCount > 0 && (
                <span className="ml-1.5 rounded-full bg-red px-1.5 py-0.2 text-[9px] font-bold text-white">
                  {pendingCount}
                </span>
              )}
            </button>
          ))}
        </nav>
      </header>

      {/* Main Content */}
      <main className="mx-auto w-full max-w-[1600px] flex-1 space-y-4 px-4 py-4">
        {error && (
          <div className="rounded-lg border border-red/50 bg-red/15 px-3.5 py-2 font-mono text-xs text-red-bright">
            {error}
          </div>
        )}
        {notice && (
          <div className="flex items-center justify-between rounded-lg border border-emerald/50 bg-emerald/15 px-3.5 py-2 font-mono text-xs text-mint">
            <span>{notice}</span>
            <button type="button" onClick={() => setNotice(null)} className="text-fog hover:text-ice">
              ✕
            </button>
          </div>
        )}

        {view === "command" && (
          <>
            {/* Row 1: Deception Map + Live Attack Feed (Numbered 1-6) */}
            <div className="grid gap-4 lg:grid-cols-[1.45fr_1fr]">
              <DeceptionMap incident={selected} traps={traps} sourceMode={sourceMode} />
              <LiveAttackFeed incident={selected} onSelectTrace={() => setView("investigations")} />
            </div>

            {/* Row 2: 5 Specialized AI Agents */}
            <FiveAgentGrid incident={selected} onSelectAgent={() => setView("agents")} />

            {/* Row 3: AI Chatbot & Reasoning + Threat Metrics & Severity */}
            <div className="grid gap-4 lg:grid-cols-[1fr_1.35fr]">
              <AssistantPanel incident={selected} />
              <ThreatMetricsPanel incident={selected} timeseries={timeseries} />
            </div>
          </>
        )}

        {view === "monitoring" && (
          <ThreatMonitoringView
            onSelectIncident={(id) => {
              setSelectedId(id);
              setView("investigations");
            }}
          />
        )}

        {view === "investigations" && (
          <InvestigationView
            incidents={details}
            selected={selected}
            onSelect={(id) => setSelectedId(id)}
            onReload={loadAll}
            onOpenReports={() => setView("reports")}
            onRequireAuth={() => setAuthOpen(true)}
            authUser={authUser}
          />
        )}

        {view === "agents" && <AgentActivityView incidents={details} />}
        {view === "honeypots" && <HoneypotsView traps={traps} />}
        {view === "redteam" && (
          <RedTeamLabView
            onSelectIncident={(id) => {
              setSelectedId(id);
              setView("investigations");
            }}
            onReload={() => loadAll()}
          />
        )}
        {view === "learning" && (
          <LearningView
            incidents={details}
            authUser={authUser}
            onRequireAuth={() => setAuthOpen(true)}
          />
        )}
        {view === "risk" && <RiskAssessmentView selected={selected} policy={policy} />}
        {view === "approvals" && (
          <ApprovalsView
            incidents={details}
            actions={actions}
            onApprove={handleDecision}
            onReload={() => loadAll(selectedId ?? undefined)}
            onRequireAuth={() => setAuthOpen(true)}
            authUser={authUser}
          />
        )}
        {view === "reports" && <ReportsView selected={selected} />}
        {view === "audit" && <AuditHistoryView />}
        {view === "settings" && (
          <div className="space-y-4">
            <SettingsAuthView
              authUser={authUser}
              health={health}
              policy={policy}
              onOpenAuth={() => setAuthOpen(true)}
              onLogout={() => setAuthUser(null)}
              onReload={() => loadAll()}
            />
            <div className="grid gap-4 md:grid-cols-2">
              <GeminiConfigCard authUser={authUser} onRequireAuth={() => setAuthOpen(true)} />
            </div>
          </div>
        )}
      </main>

      {/* Sticky Bottom Human-in-the-Loop Action Bar matching reference screenshot */}
      <footer className="no-print fixed right-0 bottom-0 left-0 z-30 border-t border-edge-bright bg-[#041310]/95 px-4 py-2.5 backdrop-blur-md">
        <div className="mx-auto flex max-w-[1600px] flex-wrap items-center justify-center gap-3 font-mono text-[11px]">
          {pendingIncident ? (
            <>
              <span className="h-2 w-2 rounded-full bg-red armar-pulse" />
              <span className="font-bold tracking-wider text-ice">
                ACTIVE DEFENSE ACTION REQUIRED:{" "}
                <span className="text-amber-bright">
                  {pendingIncident.response?.recommended_actions?.find((a) => a.requires_approval)?.action?.toUpperCase() ?? "CONTAINMENT"}{" "}
                  {pendingIncident.response?.recommended_actions?.find((a) => a.requires_approval)?.target ?? ""}
                </span>{" "}
                <span className="text-fog">(v{pendingIncident.case_version ?? 1} · REAL APP-LEVEL ENFORCEMENT)</span>
              </span>
              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={deciding}
                  onClick={() => void handleDecision(pendingIncident.id, "approve", pendingIncident.case_version)}
                  className="rounded border border-emerald bg-emerald/25 px-3 py-1 text-[10.5px] font-bold text-mint hover:bg-emerald/45 disabled:opacity-50"
                >
                  [APPROVE]
                </button>
                <button
                  type="button"
                  disabled={deciding}
                  onClick={() => void handleDecision(pendingIncident.id, "reject", pendingIncident.case_version)}
                  className="rounded border border-red/70 bg-red/15 px-3 py-1 text-[10.5px] font-bold text-red-bright hover:bg-red/30 disabled:opacity-50"
                >
                  [IGNORE]
                </button>
                <button
                  type="button"
                  onClick={() => {
                    setSelectedId(pendingIncident.id);
                    setView("approvals");
                  }}
                  className="rounded border border-edge-bright bg-hull/60 px-3 py-1 text-[10.5px] text-ice hover:border-emerald"
                >
                  [HUMAN-IN-THE-LOOP QUEUE]
                </button>
              </div>
            </>
          ) : (
            <span className="text-fog">
              <span className="text-mint">●</span> HUMAN-IN-THE-LOOP APPROVAL GATE: STANDBY · REAL ENFORCEMENT ON PROTECTED WEBSITE (NO HOST FIREWALL MUTATION)
            </span>
          )}
        </div>
      </footer>

      <AuthModal
        open={authOpen}
        onClose={() => setAuthOpen(false)}
        onAuthenticated={(user) => {
          setAuthUser(user);
          setNotice(`Signed in as ${user.display_name} (${user.role}).`);
        }}
      />

      <ProtectWebsiteModal
        open={protectOpen}
        onClose={() => setProtectOpen(false)}
        authUser={authUser}
        onRequireAuth={() => setAuthOpen(true)}
        websites={websites}
        onReload={() => loadAll()}
      />
    </div>
  );
}
