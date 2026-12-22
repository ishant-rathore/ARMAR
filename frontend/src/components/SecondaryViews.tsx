"use client";

import { useEffect, useState } from "react";
import {
  API_URL,
  type AuditEntry,
  type AuthUser,
  type DecoyTrap,
  type HealthInfo,
  type IncidentDetail,
  type PolicyInfo,
  type RawEvent,
  type SimulatedAction,
  clearAuthSession,
  fetchAudit,
  fetchEvents,
  fetchIncidentReport,
  fetchQuarantine,
  postIncidentNote,
  resetDemoState,
  rollbackAction,
} from "@/lib/api";

function sevClass(sev?: string | null): string {
  const s = (sev ?? "").toLowerCase();
  if (s === "critical") return "border-red/60 bg-red/15 text-red-bright";
  if (s === "high") return "border-amber/60 bg-amber/15 text-amber-bright";
  if (s === "medium") return "border-amber/40 bg-amber/10 text-amber-bright";
  return "border-emerald/50 bg-emerald/15 text-mint";
}

function fmt(ts?: string | null): string {
  if (!ts) return "–";
  const d = new Date(ts);
  return Number.isNaN(d.getTime()) ? ts : d.toISOString().replace("T", " ").slice(0, 19) + "Z";
}

// 1. Threat Monitoring (Searchable/Filterable Event Feed)
export function ThreatMonitoringView({
  onSelectIncident,
}: {
  onSelectIncident: (id: string) => void;
}) {
  const [events, setEvents] = useState<RawEvent[]>([]);
  const [query, setQuery] = useState("");
  const [decoyOnly, setDecoyOnly] = useState(false);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setLoading(true);
    fetchEvents({ q: query || undefined, decoy_only: decoyOnly })
      .then((res) => setEvents(res.events))
      .catch(() => setEvents([]))
      .finally(() => setLoading(false));
  }, [query, decoyOnly]);

  return (
    <div className="cmd-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-3">
        <div>
          <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
            Threat Monitoring — Normalized Event Feed
          </h2>
          <p className="font-mono text-[10px] text-fog">FR-014 · Redacted payloads · deterministic event IDs</p>
        </div>
        <div className="flex flex-wrap items-center gap-2">
          <input
            value={query}
            onChange={(e) => setQuery(e.target.value)}
            placeholder="Filter IP, type, asset, ID..."
            className="rounded-lg border border-edge bg-[#04110e] px-3 py-1.5 font-mono text-[11px] text-ice placeholder:text-fog/70 focus:border-emerald focus:outline-none"
          />
          <label className="flex cursor-pointer items-center gap-1.5 rounded-lg border border-edge bg-[#061814] px-2.5 py-1.5 font-mono text-[10px] text-mint">
            <input type="checkbox" checked={decoyOnly} onChange={(e) => setDecoyOnly(e.target.checked)} />
            Decoy Only
          </label>
        </div>
      </div>

      {loading ? (
        <p className="py-6 text-center font-mono text-xs text-fog">Loading normalized events...</p>
      ) : events.length === 0 ? (
        <p className="py-6 text-center font-mono text-xs text-fog">No matching events found.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[760px] text-left font-mono text-[10.5px]">
            <thead className="border-b border-edge text-[9.5px] tracking-wider text-fog uppercase">
              <tr>
                <th className="py-2 pr-3">UTC Time</th>
                <th className="py-2 pr-3">Event ID</th>
                <th className="py-2 pr-3">Type</th>
                <th className="py-2 pr-3">Source IP</th>
                <th className="py-2 pr-3">Asset</th>
                <th className="py-2 pr-3">Mode</th>
                <th className="py-2">Case</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge/50">
              {events.map((ev, i) => (
                <tr key={`${ev.event_id ?? i}-${i}`} className="hover:bg-hull/40">
                  <td className="py-2 pr-3 text-fog">{fmt(ev.timestamp)}</td>
                  <td className="py-2 pr-3 text-mint">{ev.event_id ?? "–"}</td>
                  <td className="py-2 pr-3">
                    <span className={`rounded border px-1.5 py-0.5 text-[9.5px] ${ev.is_decoy ? "border-emerald/60 bg-emerald/15 text-mint" : "border-edge text-ice"}`}>
                      {ev.event_type}
                    </span>
                  </td>
                  <td className="py-2 pr-3 text-amber-bright">{ev.source_ip ?? "–"}</td>
                  <td className="py-2 pr-3 text-ice/90">{ev.asset}</td>
                  <td className="py-2 pr-3 text-fog uppercase">{ev.source_mode ?? "replay"}</td>
                  <td className="py-2">
                    {ev.incident_id && (
                      <button type="button" onClick={() => onSelectIncident(ev.incident_id!)} className="text-mint hover:underline">
                        Open →
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// 2. Incident Investigation (Timeline, Evidence, Notes, Dismissal, Report link)
export function InvestigationView({
  incidents,
  selected,
  onSelect,
  onReload,
  onOpenReports,
  onRequireAuth,
  authUser,
}: {
  incidents: IncidentDetail[];
  selected: IncidentDetail | null;
  onSelect: (id: string) => void;
  onReload: (id?: string) => Promise<void>;
  onOpenReports: () => void;
  onRequireAuth: () => void;
  authUser: AuthUser | null;
}) {
  const [noteText, setNoteText] = useState("");
  const [noteCat, setNoteCat] = useState<"review" | "correction" | "dismissal" | "observation">("review");
  const [msg, setMsg] = useState<string | null>(null);

  const submitNote = async () => {
    if (!selected || !noteText.trim()) return;
    if (!authUser || authUser.role === "viewer") {
      onRequireAuth();
      return;
    }
    try {
      await postIncidentNote(selected.id, noteText.trim(), noteCat);
      setNoteText("");
      setMsg("Note recorded in append-only audit log.");
      await onReload(selected.id);
    } catch (err) {
      setMsg(err instanceof Error ? err.message : "Failed to save note.");
    }
  };

  return (
    <div className="grid gap-4 lg:grid-cols-[310px_1fr]">
      {/* Queue */}
      <div className="cmd-card rounded-xl p-3">
        <div className="mb-2 font-display text-xs font-bold tracking-widest text-mint uppercase">
          Case Queue ({incidents.length})
        </div>
        <div className="space-y-1.5 max-h-[540px] overflow-y-auto pr-1">
          {incidents.length === 0 ? (
            <p className="font-mono text-[11px] text-fog">No cases stored yet.</p>
          ) : (
            incidents.map((inc) => (
              <button
                key={inc.id}
                type="button"
                onClick={() => onSelect(inc.id)}
                className={`w-full rounded-lg border p-2.5 text-left transition-colors ${
                  selected?.id === inc.id ? "border-emerald bg-hull/70" : "border-edge/60 bg-[#051612] hover:border-edge-bright"
                }`}
              >
                <div className="flex items-center justify-between gap-2">
                  <span className="truncate font-mono text-[11px] font-bold text-ice">{inc.title}</span>
                  <span className={`shrink-0 rounded border px-1.5 py-0.5 font-mono text-[9px] ${sevClass(inc.risk_severity)}`}>
                    {inc.risk_score ?? "–"}
                  </span>
                </div>
                <div className="mt-1 font-mono text-[9.5px] text-fog">
                  v{inc.case_version ?? 1} · {(inc.source_mode ?? "replay").toUpperCase()} · {inc.approval_status}
                </div>
              </button>
            ))
          )}
        </div>
      </div>

      {/* Details */}
      <div className="cmd-card rounded-xl p-4">
        {!selected ? (
          <p className="py-10 text-center font-mono text-xs text-fog">Select an incident to inspect timeline and evidence.</p>
        ) : (
          <div className="space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3 border-b border-edge/60 pb-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className={`rounded border px-2 py-0.5 font-mono text-[10px] font-bold ${sevClass(selected.risk_severity)}`}>
                    {selected.risk_severity ?? "Unscored"} ({selected.risk_score ?? "–"}/100)
                  </span>
                  <span className="rounded border border-edge bg-hull/50 px-2 py-0.5 font-mono text-[10px] text-mint uppercase">
                    {(selected.source_mode ?? "replay").toUpperCase()}
                  </span>
                  <span className="font-mono text-[10px] text-fog">v{selected.case_version ?? 1}</span>
                </div>
                <h2 className="mt-1.5 font-display text-base font-bold text-ice">{selected.title}</h2>
                <p className="mt-0.5 font-mono text-[10px] text-fog">ID: {selected.id} · Status: {selected.status}</p>
              </div>
              <div className="flex gap-2">
                <button type="button" onClick={onOpenReports} className="rounded-lg border border-emerald bg-emerald/20 px-3 py-1.5 font-mono text-[10.5px] text-mint hover:bg-emerald/35">
                  Preview Report
                </button>
                <a
                  href={`${API_URL}/api/incidents/${selected.id}/report/markdown`}
                  className="rounded-lg border border-edge-bright bg-hull/60 px-3 py-1.5 font-mono text-[10.5px] text-ice hover:border-emerald"
                >
                  Download .md
                </a>
              </div>
            </div>

            <div className="rounded-lg border border-edge/60 bg-[#051612] p-3 font-mono text-[11px] text-ice/90">
              {selected.report?.executive_summary ?? selected.detections?.summary}
            </div>

            {/* MITRE ATT&CK Hypotheses */}
            <div>
              <h3 className="mb-1.5 font-display text-xs font-bold tracking-wider text-mint uppercase">
                MITRE ATT&amp;CK Rule Hypotheses
              </h3>
              {(selected.investigation?.techniques ?? []).length === 0 ? (
                <p className="font-mono text-[10.5px] text-fog">No ATT&amp;CK rule matches triggered.</p>
              ) : (
                <div className="flex flex-wrap gap-2">
                  {selected.investigation.techniques!.map((t) => (
                    <div key={t.technique_id} className="rounded-lg border border-amber/50 bg-amber/10 px-2.5 py-1.5 font-mono text-[10px]">
                      <span className="font-bold text-amber-bright">{t.technique_id}</span> {t.name} ({t.evidence_count} events)
                    </div>
                  ))}
                </div>
              )}
            </div>

            {/* Timeline */}
            <div>
              <h3 className="mb-1.5 font-display text-xs font-bold tracking-wider text-mint uppercase">
                Chronological Evidence Timeline ({selected.investigation?.timeline?.length ?? 0})
              </h3>
              <div className="max-h-56 overflow-y-auto rounded-lg border border-edge/60 bg-[#04110e]">
                <table className="w-full text-left font-mono text-[10px]">
                  <thead className="sticky top-0 bg-[#071f1a] text-fog uppercase">
                    <tr>
                      <th className="px-2.5 py-1.5">#</th>
                      <th className="px-2.5 py-1.5">UTC</th>
                      <th className="px-2.5 py-1.5">Type</th>
                      <th className="px-2.5 py-1.5">Asset</th>
                      <th className="px-2.5 py-1.5">Source IP</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-edge/40">
                    {(selected.investigation?.timeline ?? []).map((row) => (
                      <tr key={row.step}>
                        <td className="px-2.5 py-1.5 text-mint">{row.step}</td>
                        <td className="px-2.5 py-1.5 text-fog">{fmt(row.timestamp)}</td>
                        <td className="px-2.5 py-1.5 text-ice">{row.event_type}</td>
                        <td className="px-2.5 py-1.5 text-ice/80">{row.asset ?? "–"}</td>
                        <td className="px-2.5 py-1.5 text-amber-bright">{row.source_ip ?? "–"}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            {/* Analyst notes / correction */}
            <div className="rounded-lg border border-edge/70 bg-[#051612] p-3">
              <div className="mb-2 font-display text-xs font-bold tracking-wider text-mint uppercase">
                Analyst Review / Correction (Audited)
              </div>
              <div className="flex flex-wrap gap-2">
                <select
                  value={noteCat}
                  onChange={(e) => setNoteCat(e.target.value as typeof noteCat)}
                  className="rounded-lg border border-edge bg-[#04110e] px-2 py-1.5 font-mono text-[10.5px] text-ice"
                >
                  <option value="review">Review</option>
                  <option value="correction">Correction</option>
                  <option value="dismissal">Dismissal Reason</option>
                  <option value="observation">Observation</option>
                </select>
                <input
                  value={noteText}
                  onChange={(e) => setNoteText(e.target.value)}
                  placeholder="Record analyst finding or dismissal reason..."
                  className="min-w-[200px] flex-1 rounded-lg border border-edge bg-[#04110e] px-3 py-1.5 font-mono text-[10.5px] text-ice"
                />
                <button
                  type="button"
                  onClick={() => void submitNote()}
                  className="rounded-lg border border-emerald bg-emerald/25 px-3 py-1.5 font-mono text-[10.5px] font-bold text-mint hover:bg-emerald/40"
                >
                  Save Note
                </button>
              </div>
              {msg && <p className="mt-1.5 font-mono text-[10px] text-mint">{msg}</p>}
              {(selected.notes ?? []).length > 0 && (
                <ul className="mt-2 space-y-1 border-t border-edge/50 pt-2 font-mono text-[10px]">
                  {selected.notes!.map((n) => (
                    <li key={n.note_id} className="text-ice/90">
                      <span className="text-amber-bright">[{n.category}]</span> {n.actor_id}: {n.note}{" "}
                      <span className="text-fog">({fmt(n.timestamp)})</span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </div>
    </div>
  );
}

// 3. Agent Activity View
export function AgentActivityView({ incidents }: { incidents: IncidentDetail[] }) {
  const entries = incidents.flatMap((inc) =>
    (inc.trace ?? []).map((t) => ({ ...t, incident_id: inc.id, title: inc.title })),
  );
  return (
    <div className="cmd-card rounded-xl p-4">
      <h2 className="mb-1 font-display text-sm font-bold tracking-widest text-ice uppercase">
        Agent Activity &amp; Execution Traces
      </h2>
      <p className="mb-3 font-mono text-[10px] text-fog">
        Checkpointed runs across Sentinel, Deception, Investigator, Intelligence, Defense, and Orchestrator.
      </p>
      {entries.length === 0 ? (
        <p className="py-6 text-center font-mono text-xs text-fog">No agent runs recorded yet.</p>
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full min-w-[700px] text-left font-mono text-[10.5px]">
            <thead className="border-b border-edge text-[9.5px] text-fog uppercase">
              <tr>
                <th className="py-2 pr-3">UTC Timestamp</th>
                <th className="py-2 pr-3">Agent</th>
                <th className="py-2 pr-3">Stage</th>
                <th className="py-2 pr-3">Status</th>
                <th className="py-2 pr-3">Duration</th>
                <th className="py-2">Summary</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge/50">
              {entries.slice(0, 60).map((e, i) => (
                <tr key={i} className="hover:bg-hull/40">
                  <td className="py-2 pr-3 text-fog">{fmt(e.timestamp)}</td>
                  <td className="py-2 pr-3 text-mint">{e.agent}</td>
                  <td className="py-2 pr-3 text-amber-bright">{e.action}</td>
                  <td className="py-2 pr-3">
                    <span className={`rounded border px-1.5 py-0.5 text-[9px] uppercase ${e.action === "error" ? "border-red/60 bg-red/15 text-red-bright" : "border-emerald/50 bg-emerald/15 text-mint"}`}>
                      {e.status ?? (e.action === "error" ? "error" : "completed")}
                    </span>
                  </td>
                  <td className="py-2 pr-3 text-fog">{e.duration_ms != null ? `${e.duration_ms}ms` : "–"}</td>
                  <td className="py-2 text-ice/90">{e.summary}</td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  );
}

// 4. Honeypots View
export function HoneypotsView({ traps }: { traps: DecoyTrap[] }) {
  const [quarantine, setQuarantine] = useState<{ count: number; items: { quarantine_id: string; reason: string; source: string; received_at: string }[] }>({ count: 0, items: [] });

  useEffect(() => {
    fetchQuarantine().then(setQuarantine).catch(() => {});
  }, []);

  return (
    <div className="space-y-4">
      <div className="grid gap-4 md:grid-cols-3">
        {traps.length === 0 ? (
          <div className="cmd-card col-span-3 rounded-xl p-5 font-mono text-xs text-fog">
            No decoy traps registered yet. Start the isolated decoy service or click Simulate Threat to populate trap telemetry.
          </div>
        ) : (
          traps.map((t) => (
            <div key={t.asset} className="cmd-card rounded-xl p-4">
              <div className="flex items-center justify-between gap-2">
                <h3 className="font-display text-sm font-bold text-ice">{t.name}</h3>
                <span className={`rounded border px-2 py-0.5 font-mono text-[9.5px] uppercase ${t.status === "armed" ? "border-emerald/60 bg-emerald/15 text-mint" : "border-red/50 bg-red/15 text-red-bright"}`}>
                  {t.status}
                </span>
              </div>
              <div className="mt-1 font-mono text-[10px] text-fog">{t.asset} {t.url ? `· ${t.url}` : ""}</div>
              <div className="mt-3 grid grid-cols-3 gap-2 font-mono text-center">
                <div className="rounded border border-edge/60 bg-[#051612] p-2">
                  <div className="text-sm font-bold text-mint">{t.engagement}</div>
                  <div className="text-[9px] text-fog">EVENTS</div>
                </div>
                <div className="rounded border border-edge/60 bg-[#051612] p-2">
                  <div className="text-sm font-bold text-amber-bright">{t.connections}</div>
                  <div className="text-[9px] text-fog">UNIQUE IPS</div>
                </div>
                <div className="rounded border border-edge/60 bg-[#051612] p-2">
                  <div className="text-sm font-bold text-ice">{t.absorption}</div>
                  <div className="text-[9px] text-fog">ABSORBED</div>
                </div>
              </div>
              <div className="mt-3 flex h-10 items-end gap-1">
                {t.series.map((v, i) => {
                  const mx = Math.max(1, ...t.series);
                  return (
                    <div key={i} className="flex-1 rounded-t bg-emerald/60" style={{ height: `${Math.max(8, (v / mx) * 100)}%` }} />
                  );
                })}
              </div>
              <div className="mt-2 font-mono text-[9.5px] text-fog">Last heartbeat: {fmt(t.last_seen_at)}</div>
            </div>
          ))
        )}
      </div>

      <div className="cmd-card rounded-xl p-4">
        <h3 className="font-display text-xs font-bold tracking-widest text-mint uppercase">
          Quarantined Malformed Events ({quarantine.count})
        </h3>
        <p className="mb-2 font-mono text-[10px] text-fog">FR-001 · Invalid telemetry rows rejected safely without crashing ingestion.</p>
        {quarantine.items.length === 0 ? (
          <p className="font-mono text-[11px] text-fog">No quarantined events.</p>
        ) : (
          <ul className="space-y-1 font-mono text-[10px]">
            {quarantine.items.map((q) => (
              <li key={q.quarantine_id} className="rounded border border-amber/40 bg-amber/10 px-2.5 py-1.5 text-ice">
                <span className="text-amber-bright">{q.quarantine_id}</span> · {q.source} · {q.reason}
              </li>
            ))}
          </ul>
        )}
      </div>
    </div>
  );
}

// 5. Risk Policy View
export function RiskAssessmentView({ selected, policy }: { selected: IncidentDetail | null; policy: PolicyInfo | null }) {
  const breakdown = selected?.risk?.breakdown ?? [];
  return (
    <div className="grid gap-4 lg:grid-cols-[1.4fr_1fr]">
      <div className="cmd-card rounded-xl p-4">
        <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
          Risk Factor Breakdown {selected ? `— ${selected.title}` : ""}
        </h2>
        <p className="mb-3 font-mono text-[10px] text-fog">
          Policy {selected?.risk?.policy_version ?? policy?.policy_version ?? "v0.1"} · Deterministic weighted sum (no LLM)
        </p>
        {breakdown.length === 0 ? (
          <p className="font-mono text-xs text-fog">Select or simulate an incident to inspect factor contributions.</p>
        ) : (
          <table className="w-full text-left font-mono text-[10.5px]">
            <thead className="border-b border-edge text-[9.5px] text-fog uppercase">
              <tr>
                <th className="py-2">Factor</th>
                <th className="py-2">Raw</th>
                <th className="py-2">Norm</th>
                <th className="py-2">Wt</th>
                <th className="py-2">Pts</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-edge/50">
              {breakdown.map((f) => (
                <tr key={f.factor}>
                  <td className="py-2 text-ice">
                    <div>{f.factor}</div>
                    <div className="text-[9.5px] text-fog">{f.reason}</div>
                  </td>
                  <td className="py-2 text-amber-bright">{f.raw}</td>
                  <td className="py-2 text-fog">{f.normalized}</td>
                  <td className="py-2 text-fog">{f.weight}</td>
                  <td className="py-2 font-bold text-mint">+{f.points}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="cmd-card rounded-xl p-4">
        <h3 className="font-display text-xs font-bold tracking-widest text-mint uppercase">Severity Bands &amp; Thresholds</h3>
        <div className="mt-3 space-y-2 font-mono text-[11px]">
          {Object.entries(policy?.severity_bands ?? { Low: "0-29", Medium: "30-59", High: "60-79", Critical: "80-100" }).map(([label, range]) => (
            <div key={label} className="flex items-center justify-between rounded border border-edge/60 bg-[#051612] px-3 py-2">
              <span className={`rounded border px-2 py-0.5 text-[10px] ${sevClass(label)}`}>{label}</span>
              <span className="text-ice">{range}</span>
            </div>
          ))}
        </div>
        <div className="mt-4 rounded-lg border border-edge/60 bg-[#04110e] p-3 font-mono text-[10px] text-fog">
          Approval Gate Threshold: <span className="text-amber-bright">{policy?.approval_threshold ?? 80}/100</span><br />
          Default Simulated TTL: <span className="text-mint">{policy?.default_action_ttl_seconds ?? 3600}s</span><br />
          Confidence: <span className="text-ice">{selected?.risk?.confidence ?? "–"} ({selected?.risk?.confidence_label ?? "unknown"})</span><br />
          Unknown factors: <span className="text-amber-bright">{(selected?.risk?.unknown_factors ?? []).join(", ") || "none"}</span>
        </div>
      </div>
    </div>
  );
}

// 6. Defense Approvals & Simulated Containment TTL Ledger
export function ApprovalsView({
  incidents,
  actions,
  onApprove,
  onReload,
  onRequireAuth,
  authUser,
}: {
  incidents: IncidentDetail[];
  actions: SimulatedAction[];
  onApprove: (id: string, decision: "approve" | "reject", version?: number) => Promise<void>;
  onReload: () => Promise<void>;
  onRequireAuth: () => void;
  authUser: AuthUser | null;
}) {
  const [err, setErr] = useState<string | null>(null);
  const pending = incidents.filter((i) => i.approval_status === "pending");

  const doRollback = async (actionId: string) => {
    if (!authUser || !["approver", "admin"].includes(authUser.role)) {
      onRequireAuth();
      return;
    }
    setErr(null);
    try {
      await rollbackAction(actionId);
      await onReload();
    } catch (e) {
      setErr(e instanceof Error ? e.message : "Rollback failed");
    }
  };

  return (
    <div className="space-y-4">
      <div className="cmd-card rounded-xl p-4">
        <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
          Pending Approval Queue ({pending.length})
        </h2>
        <p className="mb-3 font-mono text-[10px] text-fog">
          RESP-01 / RESP-02 · Bound to case_version · Authenticated approver/admin role required.
        </p>
        {err && <p className="mb-2 font-mono text-[11px] text-red-bright">{err}</p>}
        {pending.length === 0 ? (
          <p className="font-mono text-xs text-fog">Queue empty. All cases reviewed or below approval threshold.</p>
        ) : (
          <div className="space-y-2.5">
            {pending.map((inc) => (
              <div key={inc.id} className="flex flex-wrap items-center justify-between gap-3 rounded-lg border border-amber/50 bg-amber/10 p-3">
                <div>
                  <div className="font-display text-xs font-bold text-ice">{inc.title} (v{inc.case_version ?? 1})</div>
                  <div className="font-mono text-[10px] text-amber-bright">
                    Risk {inc.risk_score}/100 ({inc.risk_severity}) · {inc.response.recommended_actions.filter((a) => a.requires_approval).length} gated action(s) · SIMULATION ONLY
                  </div>
                </div>
                <div className="flex gap-2">
                  <button type="button" onClick={() => void onApprove(inc.id, "approve", inc.case_version)} className="rounded-lg border border-emerald bg-emerald/25 px-3 py-1.5 font-mono text-[10.5px] font-bold text-mint hover:bg-emerald/40">
                    Approve (Simulated)
                  </button>
                  <button type="button" onClick={() => void onApprove(inc.id, "reject", inc.case_version)} className="rounded-lg border border-red/60 bg-red/15 px-3 py-1.5 font-mono text-[10.5px] font-bold text-red-bright hover:bg-red/30">
                    Reject
                  </button>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>

      <div className="cmd-card rounded-xl p-4">
        <div className="mb-2 flex items-center justify-between">
          <h3 className="font-display text-xs font-bold tracking-widest text-mint uppercase">
            Mock Containment Ledger ({actions.length})
          </h3>
          <span className="rounded border border-amber/50 bg-amber/15 px-2 py-0.5 font-mono text-[9.5px] font-bold text-amber-bright">
            SIMULATION ONLY — NO HOST FIREWALL CHANGES
          </span>
        </div>
        {actions.length === 0 ? (
          <p className="font-mono text-xs text-fog">No simulated containment actions applied yet.</p>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[760px] text-left font-mono text-[10.5px]">
              <thead className="border-b border-edge text-[9.5px] text-fog uppercase">
                <tr>
                  <th className="py-2 pr-2">ID</th>
                  <th className="py-2 pr-2">Action</th>
                  <th className="py-2 pr-2">Target</th>
                  <th className="py-2 pr-2">Status</th>
                  <th className="py-2 pr-2">Expires (UTC)</th>
                  <th className="py-2 pr-2">Approved By</th>
                  <th className="py-2">Rollback</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-edge/50">
                {actions.map((a) => (
                  <tr key={a.action_id}>
                    <td className="py-2 pr-2 text-fog">{a.action_id}</td>
                    <td className="py-2 pr-2 text-ice">{a.action_type}</td>
                    <td className="py-2 pr-2 text-amber-bright">{a.target}</td>
                    <td className="py-2 pr-2">
                      <span className={`rounded border px-1.5 py-0.5 text-[9.5px] uppercase ${a.status === "simulated_applied" ? "border-emerald/60 bg-emerald/15 text-mint" : "border-edge text-fog"}`}>
                        {a.status}
                      </span>
                    </td>
                    <td className="py-2 pr-2 text-fog">{fmt(a.expires_at)}</td>
                    <td className="py-2 pr-2 text-ice/80">{a.approved_by}</td>
                    <td className="py-2">
                      {a.status === "simulated_applied" ? (
                        <button type="button" onClick={() => void doRollback(a.action_id)} className="text-red-bright hover:underline">
                          Rollback
                        </button>
                      ) : (
                        <span className="text-fog">–</span>
                      )}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </div>
  );
}

// 7. Reports View (Markdown Export Preview + Download + Print PDF)
export function ReportsView({ selected }: { selected: IncidentDetail | null }) {
  const [markdown, setMarkdown] = useState<string>("");
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    if (!selected) {
      setMarkdown("");
      return;
    }
    setLoading(true);
    fetchIncidentReport(selected.id)
      .then((res) => setMarkdown(res.markdown))
      .catch(() => setMarkdown("Failed to load report."))
      .finally(() => setLoading(false));
  }, [selected]);

  return (
    <div className="cmd-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
            Incident Report Export (FR-016)
          </h2>
          <p className="font-mono text-[10px] text-fog">Sanitized Markdown report with evidence IDs, unknowns, and simulation boundaries.</p>
        </div>
        {selected && (
          <div className="no-print flex gap-2">
            <a href={`${API_URL}/api/incidents/${selected.id}/report/markdown`} className="rounded-lg border border-emerald bg-emerald/25 px-3 py-1.5 font-mono text-[10.5px] font-bold text-mint hover:bg-emerald/40">
              Download .md
            </a>
            <button type="button" onClick={() => window.print()} className="rounded-lg border border-edge-bright bg-hull/60 px-3 py-1.5 font-mono text-[10.5px] text-ice hover:border-emerald">
              Print / PDF
            </button>
          </div>
        )}
      </div>
      {!selected ? (
        <p className="py-8 text-center font-mono text-xs text-fog">Select or simulate an incident first.</p>
      ) : loading ? (
        <p className="py-8 text-center font-mono text-xs text-fog">Generating Markdown report...</p>
      ) : (
        <pre className="max-h-[540px] overflow-auto rounded-lg border border-edge/60 bg-[#04110e] p-4 font-mono text-[11px] leading-relaxed text-ice/90 whitespace-pre-wrap">
          {markdown}
        </pre>
      )}
    </div>
  );
}

// 8. Audit History View (Append-Only)
export function AuditHistoryView() {
  const [entries, setEntries] = useState<AuditEntry[]>([]);
  const [eventFilter, setEventFilter] = useState("");

  useEffect(() => {
    fetchAudit({ event_type: eventFilter || undefined })
      .then((res) => setEntries(res.entries))
      .catch(() => setEntries([]));
  }, [eventFilter]);

  return (
    <div className="cmd-card rounded-xl p-4">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <div>
          <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">
            Append-Only Audit History ({entries.length})
          </h2>
          <p className="font-mono text-[10px] text-fog">FR-017 / AUD-01 · Read-only; no delete or edit controls exist.</p>
        </div>
        <input
          value={eventFilter}
          onChange={(e) => setEventFilter(e.target.value)}
          placeholder="Filter event_type..."
          className="rounded-lg border border-edge bg-[#04110e] px-3 py-1.5 font-mono text-[11px] text-ice"
        />
      </div>
      <div className="overflow-x-auto">
        <table className="w-full min-w-[760px] text-left font-mono text-[10.5px]">
          <thead className="border-b border-edge text-[9.5px] text-fog uppercase">
            <tr>
              <th className="py-2 pr-2">UTC Time</th>
              <th className="py-2 pr-2">Actor</th>
              <th className="py-2 pr-2">Role</th>
              <th className="py-2 pr-2">Event Type</th>
              <th className="py-2 pr-2">Outcome</th>
              <th className="py-2">Correlation</th>
            </tr>
          </thead>
          <tbody className="divide-y divide-edge/50">
            {entries.map((a) => (
              <tr key={a.audit_id} className="hover:bg-hull/40">
                <td className="py-2 pr-2 text-fog">{fmt(a.timestamp)}</td>
                <td className="py-2 pr-2 text-ice">{a.actor_id}</td>
                <td className="py-2 pr-2 text-mint">{a.actor_role}</td>
                <td className="py-2 pr-2 text-amber-bright">{a.event_type}</td>
                <td className="py-2 pr-2 text-ice/90">{a.outcome}</td>
                <td className="py-2 text-fog">{a.correlation_id.slice(0, 12)}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}

// 9. Settings & Auth View
export function SettingsAuthView({
  authUser,
  health,
  policy,
  onOpenAuth,
  onLogout,
  onReload,
}: {
  authUser: AuthUser | null;
  health: HealthInfo | null;
  policy: PolicyInfo | null;
  onOpenAuth: () => void;
  onLogout: () => void;
  onReload: () => Promise<void>;
}) {
  const [msg, setMsg] = useState<string | null>(null);

  const handleReset = async () => {
    setMsg(null);
    try {
      const res = await resetDemoState();
      setMsg(`Reset complete (${res.incidents_deleted} incidents cleared; audit log preserved).`);
      await onReload();
    } catch (e) {
      setMsg(e instanceof Error ? e.message : "Admin role required to reset.");
    }
  };

  return (
    <div className="grid gap-4 md:grid-cols-2">
      <div className="cmd-card rounded-xl p-4 space-y-3">
        <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">Operator Identity &amp; RBAC</h2>
        <div className="rounded-lg border border-edge/60 bg-[#051612] p-3 font-mono text-[11px]">
          <div>Active user: <span className="text-mint">{authUser ? authUser.display_name : "Guest Viewer (unauthenticated)"}</span></div>
          <div>Role: <span className="text-amber-bright uppercase">{authUser?.role ?? "viewer"}</span></div>
          <div>Permissions: <span className="text-ice/80">{(authUser?.permissions ?? ["read"]).join(", ")}</span></div>
        </div>
        <div className="flex gap-2">
          <button type="button" onClick={onOpenAuth} className="rounded-lg border border-emerald bg-emerald/25 px-3 py-1.5 font-mono text-xs font-bold text-mint hover:bg-emerald/40">
            {authUser ? "Switch Role" : "Sign In"}
          </button>
          {authUser && (
            <button
              type="button"
              onClick={() => {
                clearAuthSession();
                onLogout();
              }}
              className="rounded-lg border border-edge px-3 py-1.5 font-mono text-xs text-fog hover:text-ice"
            >
              Sign Out
            </button>
          )}
        </div>
        <p className="font-mono text-[10px] text-fog">
          Demo passcodes: viewer=`armar-viewer`, analyst=`armar-analyst`, approver=`armar-approver`, admin=`armar-admin`.
        </p>
      </div>

      <div className="cmd-card rounded-xl p-4 space-y-3">
        <h2 className="font-display text-sm font-bold tracking-widest text-ice uppercase">System Health &amp; Policy (Read-Only)</h2>
        <div className="grid grid-cols-2 gap-2 font-mono text-[10.5px]">
          <div className="rounded border border-edge/60 bg-[#051612] p-2">Policy: <span className="text-mint">{policy?.policy_version ?? "v0.1"}</span></div>
          <div className="rounded border border-edge/60 bg-[#051612] p-2">Mode: <span className="text-amber-bright uppercase">{health?.source_mode ?? "replay"}</span></div>
          <div className="rounded border border-edge/60 bg-[#051612] p-2">Incidents: <span className="text-ice">{health?.counts.incidents ?? 0}</span></div>
          <div className="rounded border border-edge/60 bg-[#051612] p-2">Audit rows: <span className="text-ice">{health?.counts.audit_entries ?? 0}</span></div>
          <div className="rounded border border-edge/60 bg-[#051612] p-2">LLM Configured: <span className="text-ice">{health?.llm_configured ? "yes" : "no (grounded)"}</span></div>
          <div className="rounded border border-edge/60 bg-[#051612] p-2">Enforcement: <span className="text-mint">APP LAYER (REAL ON PROTECTED SITE)</span></div>
        </div>
        <button
          type="button"
          onClick={() => void handleReset()}
          className="rounded-lg border border-red/50 bg-red/15 px-3 py-1.5 font-mono text-xs text-red-bright hover:bg-red/25"
        >
          Reset Demo Data (Admin Only · Audit Preserved)
        </button>
        {msg && <p className="font-mono text-[10.5px] text-mint">{msg}</p>}
      </div>
    </div>
  );
}
