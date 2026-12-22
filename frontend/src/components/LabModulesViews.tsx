"use client";

import { useEffect, useState } from "react";
import {
  type AIConfigStatus,
  type AuthUser,
  type DetectionTestRun,
  type DetectionTestSpec,
  type FeedbackEntry,
  type IncidentDetail,
  type RuleProposal,
  approveRule,
  fetchAiConfig,
  fetchDetectionRuns,
  fetchDetectionTests,
  fetchFeedback,
  fetchRuleProposals,
  proposeRule,
  removeAiKey,
  runDetectionTest,
  saveAiConfig,
  submitFeedback,
  testAiConfig,
} from "@/lib/api";

function statusBadge(s: string): string {
  if (s === "DETECTED") return "border-emerald/70 bg-emerald/15 text-mint";
  if (s === "BLOCKED") return "border-teal/70 bg-teal/20 text-ice";
  if (s === "MISSED") return "border-amber/70 bg-amber/15 text-amber-bright";
  return "border-red/70 bg-red/15 text-red-bright";
}

// --- Module E: Gemini API Configuration Card (Settings → AI Configuration) ---
export function GeminiConfigCard({
  authUser,
  onRequireAuth,
}: {
  authUser: AuthUser | null;
  onRequireAuth: () => void;
}) {
  const [cfg, setCfg] = useState<AIConfigStatus | null>(null);
  const [apiKeyInput, setApiKeyInput] = useState("");
  const [model, setModel] = useState("gemini-3.5-flash-lite");
  const [showKey, setShowKey] = useState(false);
  const [busy, setBusy] = useState(false);
  const [feedback, setFeedback] = useState<string | null>(null);
  const [isErr, setIsErr] = useState(false);

  const load = async () => {
    try {
      const data = await fetchAiConfig();
      setCfg(data);
      setModel(data.model);
    } catch {
      setCfg(null);
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const ensureAdmin = () => {
    if (!authUser || authUser.role !== "admin") {
      onRequireAuth();
      setFeedback("Admin role required to update AI configuration.");
      setIsErr(true);
      return false;
    }
    return true;
  };

  const handleSave = async () => {
    if (!ensureAdmin()) return;
    setBusy(true);
    setFeedback(null);
    setIsErr(false);
    try {
      const res = await saveAiConfig({ api_key: apiKeyInput || undefined, model });
      setCfg(res);
      setApiKeyInput("");
      setFeedback("Configuration encrypted and saved securely on backend (never stored in browser).");
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : "Failed to save config.");
      setIsErr(true);
    } finally {
      setBusy(false);
    }
  };

  const handleTest = async () => {
    if (!ensureAdmin()) return;
    setBusy(true);
    setFeedback(null);
    setIsErr(false);
    try {
      const res = await testAiConfig({ api_key: apiKeyInput || undefined, model });
      if (res.ok) {
        setFeedback(`Gemini connection verified! Model ${res.model} replied: ${res.reply_preview}`);
        if (apiKeyInput) setApiKeyInput("");
      } else {
        setFeedback(`Gemini test failed: ${res.error ?? res.status}`);
        setIsErr(true);
      }
      await load();
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : "Connection test failed.");
      setIsErr(true);
    } finally {
      setBusy(false);
    }
  };

  const handleRemove = async () => {
    if (!ensureAdmin()) return;
    setBusy(true);
    try {
      const res = await removeAiKey();
      setCfg(res);
      setApiKeyInput("");
      setFeedback("Stored Gemini API key removed.");
      setIsErr(false);
    } catch (e) {
      setFeedback(e instanceof Error ? e.message : "Failed to remove key.");
      setIsErr(true);
    } finally {
      setBusy(false);
    }
  };

  return (
    <div className="cmd-card rounded-xl p-4 space-y-3 md:col-span-2">
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-edge/60 pb-2">
        <div>
          <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
            AI Configuration — Google Gemini
          </h2>
          <p className="font-mono text-[10px] text-fog">
            Keys are Fernet-encrypted on backend only · never stored in localStorage or exposed after saving
          </p>
        </div>
        <span
          className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold uppercase ${
            cfg?.connection_status === "connected"
              ? "border-emerald/70 bg-emerald/15 text-mint"
              : cfg?.connection_status === "error"
                ? "border-red/60 bg-red/15 text-red-bright"
                : "border-amber/60 bg-amber/15 text-amber-bright"
          }`}
        >
          {cfg?.connection_status ?? "loading"}
        </span>
      </div>

      <div className="grid gap-3 md:grid-cols-2 font-mono text-[11px]">
        <div>
          <label className="mb-1 block text-[10px] text-fog uppercase">Provider</label>
          <input readOnly value="Google Gemini (official google-genai SDK)" className="w-full rounded-lg border border-edge bg-[#04110e] px-3 py-2 text-mint" />
        </div>
        <div>
          <label className="mb-1 block text-[10px] text-fog uppercase">Selected Model</label>
          <select value={model} onChange={(e) => setModel(e.target.value)} className="w-full rounded-lg border border-edge bg-[#04110e] px-3 py-2 text-ice">
            {(cfg?.available_models ?? ["gemini-3.5-flash-lite", "gemini-3.8-flash", "gemini-3.5-flash"]).map((m) => (
              <option key={m} value={m}>{m}</option>
            ))}
          </select>
        </div>
        <div className="md:col-span-2">
          <label className="mb-1 block text-[10px] text-fog uppercase">
            Gemini API Key {cfg?.has_key ? `(Saved: ${cfg.key_masked} via ${cfg.key_source})` : "(Not configured)"}
          </label>
          <div className="flex gap-2">
            <input
              type={showKey ? "text" : "password"}
              value={apiKeyInput}
              onChange={(e) => setApiKeyInput(e.target.value)}
              placeholder={cfg?.has_key ? "Enter new key to replace existing encrypted key..." : "AIzaSy..."}
              className="flex-1 rounded-lg border border-edge bg-[#04110e] px-3 py-2 text-ice focus:border-emerald focus:outline-none"
            />
            <button type="button" onClick={() => setShowKey((s) => !s)} className="rounded-lg border border-edge bg-hull/50 px-3 py-2 text-[10px] text-fog hover:text-ice">
              {showKey ? "Hide" : "Show"}
            </button>
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <button type="button" disabled={busy} onClick={() => void handleSave()} className="rounded-lg border border-emerald bg-emerald/25 px-3.5 py-1.5 font-mono text-xs font-bold text-mint hover:bg-emerald/40 disabled:opacity-50">
          Save Configuration
        </button>
        <button type="button" disabled={busy} onClick={() => void handleTest()} className="rounded-lg border border-amber/70 bg-amber/15 px-3.5 py-1.5 font-mono text-xs font-bold text-amber-bright hover:bg-amber/30 disabled:opacity-50">
          Test Connection
        </button>
        {cfg?.has_key && (
          <button type="button" disabled={busy} onClick={() => void handleRemove()} className="rounded-lg border border-red/60 bg-red/15 px-3 py-1.5 font-mono text-xs text-red-bright hover:bg-red/30">
            Remove Key
          </button>
        )}
        <span className="ml-auto font-mono text-[10px] text-fog">
          Last connected: {cfg?.last_connected_at ? new Date(cfg.last_connected_at).toLocaleString() : "never"}
        </span>
      </div>

      {cfg?.last_test_error && !feedback && (
        <p className="rounded border border-red/40 bg-red/10 px-2.5 py-1.5 font-mono text-[10px] text-red-bright">
          Last error: {cfg.last_test_error}
        </p>
      )}
      {feedback && (
        <p className={`rounded border px-2.5 py-1.5 font-mono text-[10.5px] ${isErr ? "border-red/50 bg-red/10 text-red-bright" : "border-emerald/50 bg-emerald/15 text-mint"}`}>
          {feedback}
        </p>
      )}
    </div>
  );
}

// --- Module F: ARMAR Red Team / Detection Verification Lab ---
export function RedTeamLabView({
  onSelectIncident,
  onReload,
}: {
  onSelectIncident: (id: string) => void;
  onReload: () => Promise<void>;
}) {
  const [tests, setTests] = useState<DetectionTestSpec[]>([]);
  const [runs, setRuns] = useState<DetectionTestRun[]>([]);
  const [summary, setSummary] = useState({ total: 0, detected: 0, blocked: 0, missed: 0, errors: 0 });
  const [runningId, setRunningId] = useState<string | null>(null);
  const [runningAll, setRunningAll] = useState(false);

  const load = async () => {
    try {
      const [tRes, rRes] = await Promise.all([fetchDetectionTests(), fetchDetectionRuns()]);
      setTests(tRes.tests);
      setRuns(rRes.runs);
      setSummary(rRes.summary);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const runOne = async (testId: string) => {
    setRunningId(testId);
    try {
      await runDetectionTest(testId, "http://localhost:3001");
      await load();
      await onReload();
    } finally {
      setRunningId(null);
    }
  };

  const runAll = async () => {
    setRunningAll(true);
    for (const t of tests) {
      setRunningId(t.test_id);
      try {
        await runDetectionTest(t.test_id, "http://localhost:3001");
      } catch {
        // continue
      }
    }
    setRunningId(null);
    setRunningAll(false);
    await load();
    await onReload();
  };

  return (
    <div className="space-y-4">
      <div className="cmd-card flex flex-wrap items-center justify-between gap-3 rounded-xl p-4">
        <div>
          <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
            ARMAR Red Team Lab — Authorized Detection Verification
          </h2>
          <p className="font-mono text-[10px] text-fog">
            Target Allowlist LOCKED to <strong className="text-mint">http://localhost:3001</strong> · Harmless QA detection markers verified against real backend evidence
          </p>
        </div>
        <div className="flex items-center gap-3">
          <div className="flex gap-2 font-mono text-[10px]">
            <span className="rounded border border-emerald/50 bg-emerald/15 px-2 py-1 text-mint">Detected: {summary.detected}</span>
            <span className="rounded border border-teal/50 bg-teal/15 px-2 py-1 text-ice">Blocked: {summary.blocked}</span>
            <span className="rounded border border-amber/50 bg-amber/15 px-2 py-1 text-amber-bright">Missed: {summary.missed}</span>
            <span className="rounded border border-red/50 bg-red/15 px-2 py-1 text-red-bright">Errors: {summary.errors}</span>
          </div>
          <button type="button" disabled={runningAll} onClick={() => void runAll()} className="rounded-lg border border-emerald bg-emerald/25 px-3 py-1.5 font-mono text-[10.5px] font-bold text-mint hover:bg-emerald/40 disabled:opacity-50">
            {runningAll ? "Running Suite..." : "Run All 9 Tests"}
          </button>
        </div>
      </div>

      <div className="grid gap-3 md:grid-cols-3">
        {tests.map((t) => {
          const latest = runs.find((r) => r.test_id === t.test_id);
          return (
            <div key={t.test_id} className="cmd-card flex flex-col justify-between rounded-xl p-3.5">
              <div>
                <div className="flex items-start justify-between gap-2">
                  <h3 className="font-display text-xs font-bold text-ice">{t.name}</h3>
                  {latest && (
                    <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold ${statusBadge(latest.detection_status)}`}>
                      {latest.detection_status}
                    </span>
                  )}
                </div>
                <div className="mt-1 font-mono text-[9.5px] text-amber-bright">{t.owasp} · {t.endpoint}</div>
                <p className="mt-1.5 font-mono text-[10px] text-fog">{t.description}</p>
              </div>
              <div className="mt-3 flex items-center justify-between gap-2">
                <button
                  type="button"
                  disabled={runningId === t.test_id || runningAll}
                  onClick={() => void runOne(t.test_id)}
                  className="rounded border border-emerald bg-emerald/20 px-2.5 py-1 font-mono text-[10px] font-bold text-mint hover:bg-emerald/35 disabled:opacity-50"
                >
                  {runningId === t.test_id ? "Testing..." : "Run Test"}
                </button>
                {latest?.incident_id && (
                  <button type="button" onClick={() => onSelectIncident(latest.incident_id!)} className="font-mono text-[10px] text-mint hover:underline">
                    Evidence →
                  </button>
                )}
              </div>
            </div>
          );
        })}
      </div>

      {runs.length > 0 && (
        <div className="cmd-card rounded-xl p-4">
          <h3 className="mb-2 font-display text-xs font-bold tracking-widest text-mint uppercase">
            Recent Verification Runs ({runs.length})
          </h3>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[780px] text-left font-mono text-[10px]">
              <thead className="border-b border-edge text-[9.5px] text-fog uppercase">
                <tr>
                  <th className="py-2 pr-2">Test</th>
                  <th className="py-2 pr-2">HTTP</th>
                  <th className="py-2 pr-2">Result</th>
                  <th className="py-2 pr-2">Score</th>
                  <th className="py-2 pr-2">Duration</th>
                  <th className="py-2">Verified Evidence</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-edge/50">
                {runs.slice(0, 15).map((r) => (
                  <tr key={r.run_id}>
                    <td className="py-2 pr-2 text-ice">{r.test_name}</td>
                    <td className="py-2 pr-2 text-fog">{r.http_status ?? "–"}</td>
                    <td className="py-2 pr-2">
                      <span className={`rounded border px-1.5 py-0.5 text-[9px] font-bold ${statusBadge(r.detection_status)}`}>
                        {r.detection_status}
                      </span>
                    </td>
                    <td className="py-2 pr-2 text-amber-bright">{r.risk_score ?? "–"}</td>
                    <td className="py-2 pr-2 text-fog">{r.duration_ms}ms</td>
                    <td className="py-2 text-ice/85">{r.evidence_summary}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}

// --- Module H: Learning & Rule-Based Feedback Loop ---
export function LearningView({
  incidents,
  authUser,
  onRequireAuth,
}: {
  incidents: IncidentDetail[];
  authUser: AuthUser | null;
  onRequireAuth: () => void;
}) {
  const [fbEntries, setFbEntries] = useState<FeedbackEntry[]>([]);
  const [fbSummary, setFbSummary] = useState({ total: 0, true_positive: 0, false_positive: 0, false_negative: 0 });
  const [proposals, setProposals] = useState<RuleProposal[]>([]);
  const [incId, setIncId] = useState(incidents[0]?.id ?? "");
  const [label, setLabel] = useState<"true_positive" | "false_positive" | "false_negative">("true_positive");
  const [note, setNote] = useState("");
  const [ver, setVer] = useState("v0.2");
  const [desc, setDesc] = useState("");
  const [thresh, setThresh] = useState(75);
  const [msg, setMsg] = useState<string | null>(null);

  const load = async () => {
    try {
      const [fb, rp] = await Promise.all([fetchFeedback(), fetchRuleProposals()]);
      setFbEntries(fb.entries);
      setFbSummary(fb.summary);
      setProposals(rp.proposals);
    } catch {
      // ignore
    }
  };

  useEffect(() => {
    void load();
  }, []);

  const handleFb = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authUser || authUser.role === "viewer") {
      onRequireAuth();
      return;
    }
    try {
      await submitFeedback(incId || incidents[0]?.id, label, note);
      setNote("");
      setMsg("Analyst feedback recorded for historical rule evaluation.");
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Failed to save feedback");
    }
  };

  const handlePropose = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!authUser || authUser.role === "viewer") {
      onRequireAuth();
      return;
    }
    try {
      const res = await proposeRule({ version: ver, description: desc, auth_failure_threshold: 3, approval_threshold: thresh });
      setDesc("");
      setMsg(res.eval_summary);
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Proposal failed");
    }
  };

  const handleApproveProp = async (id: string) => {
    if (!authUser || authUser.role !== "admin") {
      onRequireAuth();
      return;
    }
    try {
      await approveRule(id);
      setMsg("Rule proposal approved by admin.");
      await load();
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Approval failed");
    }
  };

  return (
    <div className="space-y-4">
      <div className="cmd-card rounded-xl p-4">
        <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
          Controlled Learning &amp; Feedback History
        </h2>
        <p className="font-mono text-[10px] text-amber-bright">
          Transparency: Rule-based adaptation &amp; historical retrieval ONLY — NOT LLM self-training. Agents cannot edit their own code or permissions.
        </p>
        {msg && <p className="mt-2 rounded border border-emerald/40 bg-emerald/15 px-2.5 py-1.5 font-mono text-[10.5px] text-mint">{msg}</p>}
      </div>

      <div className="grid gap-4 lg:grid-cols-2">
        <div className="cmd-card rounded-xl p-4 space-y-3">
          <h3 className="font-display text-xs font-bold tracking-widest text-mint uppercase">
            Record Analyst Feedback (TP: {fbSummary.true_positive} · FP: {fbSummary.false_positive} · FN: {fbSummary.false_negative})
          </h3>
          <form onSubmit={(e) => void handleFb(e)} className="space-y-2 font-mono text-[10.5px]">
            <select value={incId || incidents[0]?.id || ""} onChange={(e) => setIncId(e.target.value)} className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice">
              {incidents.map((i) => <option key={i.id} value={i.id}>{i.title} ({i.risk_score}/100)</option>)}
            </select>
            <select value={label} onChange={(e) => setLabel(e.target.value as typeof label)} className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice">
              <option value="true_positive">True Positive</option>
              <option value="false_positive">False Positive</option>
              <option value="false_negative">False Negative</option>
            </select>
            <input value={note} onChange={(e) => setNote(e.target.value)} placeholder="Analyst rationale..." className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice" />
            <button type="submit" className="rounded border border-emerald bg-emerald/25 px-3 py-1.5 font-bold text-mint hover:bg-emerald/40">Submit Feedback</button>
          </form>
          <ul className="max-h-40 space-y-1 overflow-y-auto border-t border-edge/60 pt-2 font-mono text-[10px]">
            {fbEntries.map((f) => (
              <li key={f.feedback_id} className="text-ice/90">
                <span className="text-mint">[{f.label}]</span> {f.actor_id}: {f.note || "–"}
              </li>
            ))}
          </ul>
        </div>

        <div className="cmd-card rounded-xl p-4 space-y-3">
          <h3 className="font-display text-xs font-bold tracking-widest text-mint uppercase">
            Versioned Rule Proposals (Admin Approval Required)
          </h3>
          <form onSubmit={(e) => void handlePropose(e)} className="space-y-2 font-mono text-[10.5px]">
            <div className="grid grid-cols-2 gap-2">
              <input value={ver} onChange={(e) => setVer(e.target.value)} placeholder="v0.2" className="rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice" />
              <input type="number" min={30} max={100} value={thresh} onChange={(e) => setThresh(Number(e.target.value))} className="rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice" />
            </div>
            <input required value={desc} onChange={(e) => setDesc(e.target.value)} placeholder="Rule change rationale..." className="w-full rounded border border-edge bg-[#04110e] px-2.5 py-1.5 text-ice" />
            <button type="submit" className="rounded border border-amber/70 bg-amber/15 px-3 py-1.5 font-bold text-amber-bright hover:bg-amber/30">Evaluate &amp; Propose Rule</button>
          </form>
          <ul className="max-h-40 space-y-2 overflow-y-auto border-t border-edge/60 pt-2 font-mono text-[10px]">
            {proposals.map((p) => (
              <li key={p.proposal_id} className="rounded border border-edge/60 bg-[#051612] p-2">
                <div className="flex items-center justify-between gap-2">
                  <span className="font-bold text-ice">{p.version} — threshold ≥ {p.approval_threshold}</span>
                  <span className={p.status === "approved" ? "text-mint" : "text-amber-bright"}>{p.status.toUpperCase()}</span>
                </div>
                <div className="text-fog">{p.eval_summary}</div>
                {p.status === "pending" && (
                  <button type="button" onClick={() => void handleApproveProp(p.proposal_id)} className="mt-1 text-mint hover:underline">
                    Admin Approve →
                  </button>
                )}
              </li>
            ))}
          </ul>
        </div>
      </div>
    </div>
  );
}
