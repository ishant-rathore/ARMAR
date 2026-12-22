"use client";

import { useState } from "react";
import {
  type AssistantResponse,
  type IncidentDetail,
  type TimeseriesResponse,
  chatAssistant,
} from "@/lib/api";

// --- 1. Live Attack Feed (Numbered 1-6) matching reference screenshot ---
export function LiveAttackFeed({
  incident,
  onSelectTrace,
}: {
  incident: IncidentDetail | null;
  onSelectTrace: () => void;
}) {
  const entries = (incident?.trace ?? []).slice(0, 6);
  const items =
    entries.length > 0
      ? entries.map((e, i) => ({
          num: i + 1,
          ts: e.timestamp ? new Date(e.timestamp).toISOString().slice(11, 19) : "--:--:--",
          label: `${e.agent.toUpperCase()}: ${e.summary}`,
          tone:
            e.action === "error"
              ? "red"
              : e.agent.includes("Intelligence") || e.agent.includes("Defense")
                ? "amber"
                : "emerald",
        }))
      : [
          {
            num: 1,
            ts: "STANDBY",
            label: "No active incident trace. Click 'Simulate Threat' or interact with the decoy portal.",
            tone: "emerald",
          },
        ];

  return (
    <div className="cmd-card flex h-full flex-col rounded-xl p-3.5">
      <div className="mb-2.5 flex items-center justify-between gap-2">
        <h2 className="font-display text-xs font-bold tracking-[0.14em] text-ice uppercase">
          Live Attack Feed (Numbered 1–6)
        </h2>
        <button
          type="button"
          onClick={onSelectTrace}
          className="font-mono text-[10px] tracking-wider text-mint uppercase hover:underline"
        >
          Inspect →
        </button>
      </div>

      <div className="relative flex flex-1 flex-col justify-between gap-2">
        <div className="pointer-events-none absolute top-3 bottom-3 left-[13px] w-px bg-gradient-to-b from-emerald via-amber/60 to-emerald/20" />
        {items.map((item) => (
          <button
            key={item.num}
            type="button"
            onClick={onSelectTrace}
            className="group relative flex items-start gap-2.5 rounded-lg border border-edge/50 bg-[#061814]/85 px-2.5 py-2 text-left transition-colors hover:border-emerald/70 hover:bg-hull/50"
          >
            <span
              className={`relative z-10 mt-0.5 flex h-5 w-5 shrink-0 items-center justify-center rounded-full border font-mono text-[10px] font-bold ${
                item.tone === "red"
                  ? "border-red bg-red/20 text-red-bright"
                  : item.tone === "amber"
                    ? "border-amber bg-amber/20 text-amber-bright"
                    : "border-emerald bg-emerald/20 text-mint"
              }`}
            >
              {item.num}
            </span>
            <span className="min-w-0 flex-1 font-mono text-[10.5px] leading-snug text-ice/90">
              <span className="mr-1.5 text-mint">[{item.ts}]</span>
              <span className="break-words">{item.label}</span>
            </span>
          </button>
        ))}
      </div>
    </div>
  );
}

// --- 2. Five Specialized AI Agents Horizontal Grid ---
const AGENT_SPECS = [
  {
    idx: "AI 1",
    match: "Sentinel",
    title: "SENTINEL AGENT",
    role: "Threat Detection",
    bullets: ["Network traffic & anomalies", "Login failure bursts"],
  },
  {
    idx: "AI 2",
    match: "Deception",
    title: "DECEPTION AGENT",
    role: "Trap Management",
    bullets: ["Isolated Docker honeypots", "Decoy services & bait"],
  },
  {
    idx: "AI 3",
    match: "Investigator",
    title: "INVESTIGATOR AGENT",
    role: "Attack Analysis",
    bullets: ["Forensic timeline builder", "Evidence-linked findings"],
  },
  {
    idx: "AI 4",
    match: "Intelligence",
    title: "INTELLIGENCE AGENT",
    role: "Threat Intelligence",
    bullets: ["Deterministic 0–100 score", "MITRE ATT&CK hypotheses"],
  },
  {
    idx: "AI 5",
    match: "Defense",
    title: "DEFENSE AGENT",
    role: "Active Defense",
    bullets: ["Simulated IP block / TTL", "Human-approved reports"],
  },
];

export function FiveAgentGrid({
  incident,
  onSelectAgent,
}: {
  incident: IncidentDetail | null;
  onSelectAgent: () => void;
}) {
  const trace = incident?.trace ?? [];
  return (
    <section>
      <div className="mb-2 flex items-center gap-3">
        <span className="font-display text-[11px] font-bold tracking-[0.16em] text-mint uppercase">
          Specialized AI Agents — Pipeline Status
        </span>
        <span className="h-px flex-1 bg-gradient-to-r from-edge-bright/80 to-transparent" />
        <span className="font-mono text-[10px] text-fog">
          {incident?.investigation?.ai_analysis
            ? `AI: Gemini ${incident.investigation.ai_analysis.status.toUpperCase()}${incident.investigation.ai_analysis.duration_ms != null ? ` (${incident.investigation.ai_analysis.duration_ms}ms)` : ""} · `
            : ""}
          5 logical roles · LangGraph workflow
        </span>
      </div>
      <div className="grid grid-cols-1 gap-3 sm:grid-cols-2 lg:grid-cols-5">
        {AGENT_SPECS.map((spec) => {
          const entry = [...trace].reverse().find((t) => t.agent.includes(spec.match));
          const isError = entry?.action === "error";
          const status = isError ? "ERROR" : entry ? "DONE" : "IDLE";
          const extra =
            spec.match === "Intelligence" && incident?.risk_score != null
              ? `Risk Score ${incident.risk_score}/100`
              : entry
                ? entry.action.replaceAll("_", " ")
                : spec.bullets[1];
          return (
            <button
              key={spec.idx}
              type="button"
              onClick={onSelectAgent}
              className="cmd-card cmd-card-hover flex flex-col rounded-xl p-3 text-left transition-all"
            >
              <div className="flex items-center justify-between gap-2">
                <span className="font-display text-[11px] font-bold tracking-wider text-mint">
                  {spec.idx} <span className="text-ice">{spec.title}</span>
                </span>
                <span
                  className={`flex items-center gap-1 rounded border px-1.5 py-0.5 font-mono text-[9px] font-bold ${
                    status === "ERROR"
                      ? "border-red/60 bg-red/15 text-red-bright"
                      : status === "DONE"
                        ? "border-emerald/60 bg-emerald/15 text-mint"
                        : "border-edge bg-hull/50 text-fog"
                  }`}
                >
                  <span
                    className={`h-1.5 w-1.5 rounded-full ${
                      status === "ERROR" ? "bg-red" : status === "DONE" ? "bg-emerald-bright" : "bg-fog"
                    }`}
                  />
                  {status}
                </span>
              </div>
              <div className="mt-1 text-[11px] font-medium text-ice/85">{spec.role}</div>
              <ul className="mt-2 space-y-1 font-mono text-[10px] text-fog">
                <li className="truncate">• {spec.bullets[0]}</li>
                <li className="truncate text-mint/90">
                  • {extra}
                  {entry?.duration_ms != null ? ` · ${entry.duration_ms}ms` : ""}
                  {isError ? " · ERROR" : ""}
                </li>
              </ul>
            </button>
          );
        })}
      </div>
    </section>
  );
}

// --- 3. AI Assistant Chat & Reasoning Panel ---
type ChatMsg = { role: "assistant" | "user"; text: string; meta?: string };

export function AssistantPanel({ incident }: { incident: IncidentDetail | null }) {
  const [input, setInput] = useState("");
  const [loading, setLoading] = useState(false);
  const [messages, setMessages] = useState<ChatMsg[]>([]);

  const reasoningText = incident
    ? `Analyzing ${incident.title} (${(incident.source_mode ?? "replay").toUpperCase()}). ${
        incident.detections?.event_count ?? 0
      } event(s), ${incident.deception?.interaction_count ?? 0} decoy interaction(s). Risk score evaluated at ${
        incident.risk_score ?? "–"
      }/100 (${incident.risk_severity ?? "Unscored"}). ${
        incident.approval_status === "pending"
          ? "Action recommended: human approval required for simulated containment."
          : `Current approval state: ${incident.approval_status}.`
      }`
    : "Awaiting telemetry. Trigger 'Simulate Threat' or connect an isolated decoy sensor to inspect evidence-grounded agent reasoning.";

  const send = async (textOverride?: string) => {
    const prompt = (textOverride ?? input).trim();
    if (!prompt || loading) return;
    setInput("");
    setMessages((prev) => [...prev, { role: "user", text: prompt }]);
    setLoading(true);
    try {
      const res: AssistantResponse = await chatAssistant(prompt, incident?.id);
      setMessages((prev) => [
        ...prev,
        {
          role: "assistant",
          text: res.reply,
          meta: `${res.mode_label} · refs: ${res.evidence_refs.length}`,
        },
      ]);
    } catch {
      setMessages((prev) => [
        ...prev,
        { role: "assistant", text: "Unable to reach reasoning backend. Check API connection." },
      ]);
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="cmd-card flex h-full min-h-[250px] flex-col rounded-xl p-3.5">
      <div className="mb-2 flex items-center justify-between border-b border-edge/60 pb-2">
        <div className="flex items-center gap-2">
          <span className="flex h-5 w-5 items-center justify-center rounded border border-emerald/60 bg-emerald/15 font-mono text-[10px] text-mint">
            AI
          </span>
          <span className="font-display text-xs font-bold tracking-[0.14em] text-ice uppercase">
            AI Assistant Chat &amp; Reasoning
          </span>
        </div>
        <button
          type="button"
          onClick={() => setMessages([])}
          className="font-mono text-[10px] text-fog hover:text-mint"
        >
          Clear
        </button>
      </div>

      {/* Autonomous reasoning summary box */}
      <div className="mb-2.5 rounded-lg border border-emerald/35 bg-[#051814] p-2.5 font-mono text-[10.5px] leading-relaxed">
        <div className="mb-1 text-[9.5px] font-bold tracking-wider text-mint uppercase">
          Autonomous Agent Reasoning:
        </div>
        <p className="text-ice/90">{reasoningText}</p>
      </div>

      {/* Chat scroll area */}
      <div className="mb-2 flex max-h-[115px] flex-1 flex-col gap-1.5 overflow-y-auto pr-1">
        {messages.map((m, idx) => (
          <div
            key={idx}
            className={`rounded-lg px-2.5 py-1.5 text-[11px] leading-snug whitespace-pre-wrap ${
              m.role === "user"
                ? "ml-8 border border-edge-bright bg-hull/70 text-ice"
                : "mr-4 border border-emerald/30 bg-[#041411] text-mint/95"
            }`}
          >
            {m.text}
            {m.meta && <div className="mt-1 font-mono text-[9px] text-fog">{m.meta}</div>}
          </div>
        ))}
        {loading && <div className="font-mono text-[10px] text-fog">Reasoning from stored evidence...</div>}
      </div>

      {/* Quick prompt chips */}
      <div className="mb-2 flex flex-wrap gap-1.5">
        {["Why is score high?", "List evidence", "MITRE ATT&CK?", "What is unknown?"].map((chip) => (
          <button
            key={chip}
            type="button"
            onClick={() => void send(chip)}
            className="rounded-full border border-edge bg-[#061b16] px-2 py-0.5 font-mono text-[9.5px] text-fog transition-colors hover:border-emerald/70 hover:text-mint"
          >
            {chip}
          </button>
        ))}
      </div>

      {/* Input */}
      <form
        onSubmit={(e) => {
          e.preventDefault();
          void send();
        }}
        className="flex gap-2"
      >
        <input
          value={input}
          onChange={(e) => setInput(e.target.value)}
          placeholder="Ask ARMAR AI about this incident..."
          className="min-w-0 flex-1 rounded-lg border border-edge bg-[#04110e] px-3 py-1.5 font-mono text-[11px] text-ice placeholder:text-fog/70 focus:border-emerald focus:outline-none"
        />
        <button
          type="submit"
          disabled={loading}
          className="rounded-lg border border-emerald bg-emerald/25 px-3 py-1.5 font-mono text-[11px] font-bold text-mint transition-colors hover:bg-emerald/40 disabled:opacity-50"
        >
          Send
        </button>
      </form>
    </div>
  );
}

// --- 4. Threat Metrics & Severity (Donut Ring + Diversions vs Production Chart) ---
export function ThreatMetricsPanel({
  incident,
  timeseries,
}: {
  incident: IncidentDetail | null;
  timeseries: TimeseriesResponse | null;
}) {
  const score = incident?.risk_score ?? 0;
  const severity = (incident?.risk_severity ?? "NONE").toUpperCase();
  const radius = 52;
  const circ = 2 * Math.PI * radius;
  const dash = (Math.max(0, Math.min(100, score)) / 100) * circ;
  const ringColor =
    score >= 80 ? "#ef4444" : score >= 60 ? "#f59e0b" : score >= 30 ? "#fbbf24" : "#10b981";

  const series = timeseries?.series ?? [];
  const maxVal = Math.max(
    1,
    ...series.map((p) => Math.max(p.decoy_diversions, p.production_load)),
  );

  const chartW = 320;
  const chartH = 128;
  const padX = 18;
  const padY = 14;
  const stepX = series.length > 1 ? (chartW - padX * 2) / (series.length - 1) : 0;

  const toPoints = (key: "decoy_diversions" | "production_load") =>
    series.map((pt, i) => {
      const x = series.length > 1 ? padX + i * stepX : chartW / 2;
      const y = chartH - padY - (pt[key] / maxVal) * (chartH - padY * 2);
      return `${x.toFixed(1)},${y.toFixed(1)}`;
    });

  const decoyPts = toPoints("decoy_diversions");
  const prodPts = toPoints("production_load");

  return (
    <div className="cmd-card flex h-full min-h-[250px] flex-col rounded-xl p-3.5">
      <div className="mb-2 flex items-center justify-between">
        <h2 className="font-display text-xs font-bold tracking-[0.14em] text-ice uppercase">
          Threat Metrics &amp; Severity
        </h2>
        <span className="font-mono text-[10px] text-fog">
          Policy {incident?.risk?.policy_version ?? "v0.1"} · deterministic
        </span>
      </div>

      <div className="grid flex-1 grid-cols-1 items-center gap-4 md:grid-cols-[190px_1fr]">
        {/* Severity Donut Gauge */}
        <div className="flex flex-col items-center justify-center">
          <div className="mb-1 font-mono text-[10px] tracking-widest text-fog uppercase">
            Severity Level
          </div>
          <div className="relative h-36 w-36">
            <svg viewBox="0 0 140 140" className="h-full w-full -rotate-90">
              <circle cx="70" cy="70" r={radius} fill="none" stroke="#11332b" strokeWidth="13" />
              {/* Reference threshold segments */}
              <circle
                cx="70"
                cy="70"
                r={radius}
                fill="none"
                stroke={ringColor}
                strokeWidth="13"
                strokeLinecap="round"
                strokeDasharray={`${dash} ${circ}`}
                style={{ filter: `drop-shadow(0 0 6px ${ringColor})` }}
              />
            </svg>
            <div className="absolute inset-0 flex flex-col items-center justify-center text-center">
              <span className="font-display text-xl font-bold text-ice">{score}/100</span>
              <span
                className="font-mono text-[10px] font-bold tracking-widest uppercase"
                style={{ color: ringColor }}
              >
                {severity}
              </span>
            </div>
          </div>
          <div className="mt-1 flex gap-3 font-mono text-[9.5px] text-fog">
            <span>Conf: {incident?.risk?.confidence ?? "–"}</span>
            <span>Cov: {incident?.risk?.coverage != null ? `${Math.round(incident.risk.coverage * 100)}%` : "–"}</span>
          </div>
        </div>

        {/* Honeypot Diversions vs Production Load Chart */}
        <div className="flex h-full flex-col">
          <div className="mb-1.5 flex items-center justify-between gap-2">
            <span className="font-mono text-[10px] tracking-wider text-fog uppercase">
              Honeypot Diversions vs Production Load
            </span>
            <div className="flex items-center gap-3 font-mono text-[9.5px]">
              <span className="flex items-center gap-1 text-mint">
                <span className="h-2 w-2 rounded-full bg-emerald-bright" /> Decoy ({timeseries?.totals.decoy_events ?? 0})
              </span>
              <span className="flex items-center gap-1 text-amber-bright">
                <span className="h-2 w-2 rounded-full bg-amber" /> Baseline ({timeseries?.totals.production_events ?? 0})
              </span>
            </div>
          </div>

          <div className="relative flex-1 rounded-lg border border-edge/60 bg-[#04110e] p-2">
            {series.length === 0 ? (
              <div className="flex h-full min-h-[120px] items-center justify-center font-mono text-[10.5px] text-fog">
                No event buckets yet — run Simulate or Replay Benign.
              </div>
            ) : (
              <svg viewBox={`0 0 ${chartW} ${chartH}`} className="h-full min-h-[128px] w-full">
                {[0.25, 0.5, 0.75].map((r) => (
                  <line
                    key={r}
                    x1={padX}
                    x2={chartW - padX}
                    y1={padY + (chartH - padY * 2) * r}
                    y2={padY + (chartH - padY * 2) * r}
                    stroke="rgba(22,92,76,0.45)"
                    strokeDasharray="3 4"
                  />
                ))}
                {/* Decoy area + line */}
                {decoyPts.length > 1 && (
                  <polygon
                    points={`${padX},${chartH - padY} ${decoyPts.join(" ")} ${padX + (decoyPts.length - 1) * stepX},${chartH - padY}`}
                    fill="rgba(16,185,129,0.22)"
                  />
                )}
                {decoyPts.length > 0 && (
                  <polyline fill="none" stroke="#34d399" strokeWidth="2.2" points={decoyPts.join(" ")} />
                )}
                {/* Production baseline line */}
                {prodPts.length > 0 && (
                  <polyline fill="none" stroke="#f59e0b" strokeWidth="2" points={prodPts.join(" ")} />
                )}
                {series.map((pt, i) => {
                  const x = series.length > 1 ? padX + i * stepX : chartW / 2;
                  const yD = chartH - padY - (pt.decoy_diversions / maxVal) * (chartH - padY * 2);
                  return (
                    <g key={pt.bucket}>
                      <circle cx={x} cy={yD} r="2.8" fill="#34d399" />
                      {(i === 0 || i === series.length - 1 || i === Math.floor(series.length / 2)) && (
                        <text x={x} y={chartH - 2} textAnchor="middle" fill="#6fa89c" fontSize="8.5" fontFamily="monospace">
                          {pt.bucket}
                        </text>
                      )}
                    </g>
                  );
                })}
              </svg>
            )}
          </div>
          <div className="mt-1 text-right font-mono text-[9.5px] text-fog">
            Measured from stored incident events · Deception ratio: {timeseries?.totals.deception_ratio_pct ?? 0}%
          </div>
        </div>
      </div>
    </div>
  );
}
