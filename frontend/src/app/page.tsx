"use client";

import { useCallback, useEffect, useMemo, useState } from "react";
import AgentPipeline from "@/components/AgentPipeline";
import DecisionHub, { type FeedItem, type TrapHealth } from "@/components/DecisionHub";
import Sidebar from "@/components/Sidebar";
import ThreatWindow from "@/components/ThreatWindow";
import TopBar from "@/components/TopBar";
import { Panel, severityBadgeClass } from "@/components/ui";
import {
  type ApprovalDecision,
  API_URL,
  type IncidentDetail,
  WS_URL,
  fetchDecoys,
  fetchIncident,
  fetchIncidents,
  postApproval,
  simulateIncident,
} from "@/lib/api";

function formatTime(value: string): string {
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

export default function OverviewPage() {
  const [details, setDetails] = useState<IncidentDetail[]>([]);
  const [traps, setTraps] = useState<TrapHealth[]>([]);
  const [selectedId, setSelectedId] = useState<string | null>(null);
  const [online, setOnline] = useState(false);
  const [busy, setBusy] = useState(false);
  const [deciding, setDeciding] = useState(false);
  const [error, setError] = useState<string | null>(null);

  const loadTraps = useCallback(async (): Promise<void> => {
    try {
      const data = await fetchDecoys();
      setTraps(data.traps);
    } catch {
      // Keep the last known trap list. The main load() sets the offline banner.
    }
  }, []);

  const load = useCallback(
    async (selectId?: string): Promise<void> => {
      try {
        const list = await fetchIncidents();
        const recent = list.slice(0, 10);
        const full = await Promise.all(recent.map((item) => fetchIncident(item.id)));
        setDetails(full);
        setSelectedId((current) => {
          if (selectId) return selectId;
          if (current && full.some((item) => item.id === current)) return current;
          return full[0]?.id ?? null;
        });
        setOnline(true);
        setError(null);
        void loadTraps();
      } catch {
        setOnline(false);
        setError(`Cannot reach the ARMAR API at ${API_URL}. Start the backend first.`);
      }
    },
    [loadTraps],
  );

  useEffect(() => {
    void load();
  }, [load]);

  useEffect(() => {
    // Heartbeats and new events change trap health; refresh it every 5 seconds.
    const timer = window.setInterval(() => {
      void loadTraps();
    }, 5000);
    return () => window.clearInterval(timer);
  }, [loadTraps]);

  useEffect(() => {
    // Live updates: the backend pushes a message when an incident is created or updated.
    const socket = new WebSocket(WS_URL);
    socket.onmessage = (event) => {
      let selectId: string | undefined;
      try {
        const data = JSON.parse(String(event.data)) as { type?: string; incident_id?: string };
        if (data.type === "incident_created" && data.incident_id) selectId = data.incident_id;
      } catch {
        // Ignore messages that are not JSON.
      }
      void load(selectId);
    };
    socket.onerror = () => socket.close();
    return () => socket.close();
  }, [load]);

  const selected = useMemo(
    () => details.find((item) => item.id === selectedId) ?? null,
    [details, selectedId],
  );

  const feed = useMemo<FeedItem[]>(
    () =>
      details
        .flatMap((incident) =>
          (incident.trace ?? []).map((entry) => ({
            timestamp: entry.timestamp,
            agent: entry.agent,
            summary: entry.summary,
          })),
        )
        .sort((a, b) => (b.timestamp ?? "").localeCompare(a.timestamp ?? ""))
        .slice(0, 7),
    [details],
  );

  const trapsArmed = traps.filter((trap) => trap.status === "armed").length;

  const runSimulation = async (): Promise<void> => {
    setBusy(true);
    try {
      const created = await simulateIncident();
      await load(created.id);
    } catch {
      setError("Simulation failed. Check that the backend is running.");
    } finally {
      setBusy(false);
    }
  };

  const decide = async (decision: ApprovalDecision): Promise<void> => {
    if (!selected) return;
    setDeciding(true);
    try {
      await postApproval(selected.id, decision);
      await load(selected.id);
    } catch {
      setError("Could not record the decision. The incident may no longer wait for approval.");
    } finally {
      setDeciding(false);
    }
  };

  return (
    <div className="flex min-h-screen flex-col">
      <TopBar
        online={online}
        trapsArmed={trapsArmed}
        trapsTotal={traps.length}
        busy={busy}
        onSimulate={() => void runSimulation()}
      />

      <div className="flex flex-1">
        <Sidebar online={online} />

        <main className="min-w-0 flex-1 px-4 py-5 lg:px-6">
          {error && (
            <div className="mb-4 rounded-lg border border-red/40 bg-red/10 px-4 py-3 text-sm text-red">
              {error}
            </div>
          )}

          <div className="grid gap-5 xl:grid-cols-[1.35fr_1fr]">
            <div className="min-w-0 space-y-5">
              <h1 className="font-display text-xl font-bold tracking-wide">
                Live Active Defense &amp; 3D Threat Window
              </h1>
              <ThreatWindow incident={selected} />
              <AgentPipeline incident={selected} />

              <Panel>
                <div className="mb-3 flex items-center justify-between gap-2">
                  <h2 className="font-display text-sm font-semibold tracking-[0.12em] uppercase">
                    Incident Queue
                  </h2>
                  <span className="text-[10px] tracking-wider text-fog uppercase">
                    {details.length} recent
                  </span>
                </div>
                {details.length === 0 ? (
                  <p className="text-sm text-fog">
                    No incidents yet. Select &quot;Simulate Live Threat&quot; to send simulated events, or
                    open the decoy service on port 8081 and interact with it.
                  </p>
                ) : (
                  <ul className="divide-y divide-edge/60">
                    {details.map((incident) => (
                      <li key={incident.id}>
                        <button
                          type="button"
                          onClick={() => setSelectedId(incident.id)}
                          className={`flex w-full items-center justify-between gap-3 rounded-md px-2 py-2.5 text-left transition-colors hover:bg-hull/50 ${
                            selectedId === incident.id ? "bg-hull/60" : ""
                          }`}
                        >
                          <span className="min-w-0">
                            <span className="block truncate text-[13px] font-medium">{incident.title}</span>
                            <span className="font-mono text-[10px] text-fog">
                              {formatTime(incident.created_at)} · {incident.source} · {incident.approval_status}
                            </span>
                          </span>
                          <span className="flex shrink-0 items-center gap-2">
                            <span className="font-mono text-sm">{incident.risk_score ?? "–"}</span>
                            <span
                              className={`rounded-md border px-2 py-0.5 text-[10px] font-medium ${severityBadgeClass(incident.risk_severity)}`}
                            >
                              {incident.risk_severity ?? "Unscored"}
                            </span>
                          </span>
                        </button>
                      </li>
                    ))}
                  </ul>
                )}
              </Panel>
            </div>

            <div className="min-w-0 space-y-5">
              <h2 className="font-display text-xl font-bold tracking-wide">
                Operational Control &amp; Decision Hub
              </h2>
              <DecisionHub
                incident={selected}
                deciding={deciding}
                trapHealth={traps}
                feed={feed}
                onDecision={(decision) => void decide(decision)}
              />
            </div>
          </div>
        </main>
      </div>
    </div>
  );
}
