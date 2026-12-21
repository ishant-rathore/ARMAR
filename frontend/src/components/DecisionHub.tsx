import type { DecoyTrap, IncidentDetail } from "@/lib/api";
import { Panel } from "./ui";

export type TrapHealth = DecoyTrap;

export type FeedItem = {
  timestamp?: string;
  agent: string;
  summary: string;
};

type Props = {
  incident: IncidentDetail | null;
  deciding: boolean;
  trapHealth: TrapHealth[];
  feed: FeedItem[];
  onDecision: (decision: "approve" | "reject") => void;
};

const SEVERITY_TONE: Record<string, { card: string; text: string }> = {
  Critical: { card: "border-red/50 bg-red/10", text: "text-red" },
  High: { card: "border-red/40 bg-red/10", text: "text-red" },
  Medium: { card: "border-amber/40 bg-amber/10", text: "text-amber" },
  Low: { card: "border-emerald/40 bg-emerald/10", text: "text-emerald" },
};

function formatClock(value?: string | null): string {
  if (!value) return "--:--:--";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleTimeString([], { hour12: false });
}

function formatDateTime(value?: string): string {
  if (!value) return "";
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? value : date.toLocaleString();
}

function AlertCard({ incident }: { incident: IncidentDetail | null }) {
  if (!incident) {
    return (
      <Panel>
        <p className="text-sm text-fog">
          No incident selected. Select an incident from the queue or run the simulated threat.
        </p>
      </Panel>
    );
  }

  const severity = incident.risk?.severity ?? "Unscored";
  const score = incident.risk?.score;
  const tone = SEVERITY_TONE[incident.risk?.severity ?? ""] ?? { card: "border-edge bg-navy/70", text: "text-fog" };
  const title = `${severity.toUpperCase()} INCIDENT ALERT${score != null ? ` — ${score}/100 RISK` : ""}`;

  const origins = (incident.intelligence?.indicators ?? []).map((item) => item.value).join(", ") || "unknown";
  const methods =
    (incident.investigation?.techniques ?? []).map((item) => item.name).join(", ") || "No technique matched the rule table";
  const targets =
    (incident.deception?.decoy_resources ?? []).join(", ") || (incident.detections?.assets ?? []).join(", ") || "unknown";

  return (
    <Panel className={tone.card}>
      <div className="mb-3 flex items-center gap-2">
        <span className={`text-base leading-none ${tone.text}`} aria-hidden="true">
          ⚠
        </span>
        <h3 className={`font-display text-sm font-bold tracking-[0.08em] ${tone.text}`}>{title}</h3>
      </div>
      <p className="mb-2 text-[11px] font-semibold tracking-wider text-fog uppercase">Attacker Details</p>
      <dl className="grid grid-cols-[86px_1fr] gap-y-1.5 text-[13px]">
        <dt className="text-fog">Source IP</dt>
        <dd className="font-mono break-words text-ice">{origins}</dd>
        <dt className="text-fog">Method</dt>
        <dd className="text-ice">{methods}</dd>
        <dt className="text-fog">Target</dt>
        <dd className="text-ice">{targets}</dd>
      </dl>
      <p className="mt-3 text-[11px] text-fog">
        Status: {incident.status} · Approval: {incident.approval_status} · Source: {incident.source}
      </p>
    </Panel>
  );
}

function ActionCard({
  incident,
  deciding,
  onDecision,
}: {
  incident: IncidentDetail | null;
  deciding: boolean;
  onDecision: (decision: "approve" | "reject") => void;
}) {
  if (!incident) return null;

  const actions = incident.response?.recommended_actions ?? [];
  const needingApproval = actions.filter((action) => action.requires_approval);
  const approval = incident.response?.approval;

  if (incident.approval_status === "pending" && needingApproval.length > 0) {
    return (
      <Panel className="border-amber/50 bg-amber/5">
        <div className="mb-2 flex items-center gap-2">
          <span
            className="flex h-5 w-5 items-center justify-center rounded-full border border-amber/60 text-[10px] font-bold text-amber"
            aria-hidden="true"
          >
            H
          </span>
          <h3 className="font-display text-sm font-bold tracking-[0.08em] text-amber">
            PENDING HUMAN-IN-THE-LOOP ACTION
          </h3>
        </div>
        <p className="text-[11px] font-semibold tracking-wider text-fog uppercase">Recommended</p>
        <ul className="mt-1 space-y-1 text-[13px]">
          {needingApproval.map((action) => (
            <li key={`${action.action}-${action.target}`}>
              <span className="font-mono text-amber">{action.action}</span> →{" "}
              <span className="font-mono break-all text-ice">{action.target}</span>
            </li>
          ))}
        </ul>
        <div className="mt-4 flex flex-wrap gap-2">
          <button
            type="button"
            onClick={() => onDecision("approve")}
            disabled={deciding}
            title="Records your approval. No action is executed in this skeleton."
            className="rounded-lg bg-red px-5 py-2 text-xs font-bold tracking-wide text-abyss transition-colors hover:bg-red/90 disabled:opacity-50"
          >
            {deciding ? "RECORDING..." : "APPROVE"}
          </button>
          <button
            type="button"
            onClick={() => onDecision("reject")}
            disabled={deciding}
            className="rounded-lg border border-edge bg-hull/60 px-5 py-2 text-xs font-bold tracking-wide text-ice transition-colors hover:bg-hull disabled:opacity-50"
          >
            DISMISS
          </button>
        </div>
        <p className="mt-3 text-[11px] text-fog">
          Approval records your decision only. No defensive action is executed in this skeleton.
        </p>
      </Panel>
    );
  }

  if (incident.approval_status === "approved") {
    return (
      <Panel className="border-emerald/40 bg-emerald/5">
        <h3 className="font-display text-sm font-bold tracking-[0.08em] text-emerald">APPROVED — DECISION RECORDED</h3>
        <p className="mt-1 text-[12px] text-fog">
          {approval?.decided_at ? `Recorded at ${formatDateTime(approval.decided_at)}. ` : ""}
          No action was executed. Execution is not implemented in this skeleton.
        </p>
      </Panel>
    );
  }

  if (incident.approval_status === "rejected") {
    return (
      <Panel className="border-edge bg-navy/70">
        <h3 className="font-display text-sm font-bold tracking-[0.08em] text-ice">DISMISSED — DECISION RECORDED</h3>
        <p className="mt-1 text-[12px] text-fog">
          {approval?.decided_at ? `Recorded at ${formatDateTime(approval.decided_at)}. ` : ""}
          The incident is closed.
        </p>
      </Panel>
    );
  }

  return (
    <Panel>
      <h3 className="font-display text-sm font-bold tracking-[0.08em] text-ice">HUMAN-IN-THE-LOOP</h3>
      <p className="mt-1 text-[12px] text-fog">
        No action needs approval for this incident. {actions.length} recommendation(s) recorded, none executed.
      </p>
    </Panel>
  );
}

function Sparkline({ values, stroke }: { values: number[]; stroke: string }) {
  const width = 140;
  const height = 30;
  const points = values.length > 1 ? values : [values[0] ?? 0, values[0] ?? 0];
  const max = Math.max(...points, 1);
  const step = width / (points.length - 1);
  const coords = points
    .map((value, index) => `${(index * step).toFixed(1)},${(height - 4 - (value / max) * (height - 8)).toFixed(1)}`)
    .join(" ");

  return (
    <svg viewBox={`0 0 ${width} ${height}`} className="mt-2 h-8 w-full" preserveAspectRatio="none" aria-hidden="true">
      <polyline points={coords} fill="none" stroke={stroke} strokeWidth="2" strokeLinecap="round" strokeLinejoin="round" />
    </svg>
  );
}

function TrapHealthCard({ traps }: { traps: TrapHealth[] }) {
  const armed = traps.filter((trap) => trap.status === "armed").length;
  return (
    <Panel>
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="font-display text-sm font-semibold tracking-[0.08em] text-ice">Deception Trap Health</h2>
        <span className="text-[10px] tracking-wider text-fog uppercase">
          {armed}/{traps.length} armed
        </span>
      </div>
      {traps.length === 0 ? (
        <p className="text-sm text-fog">
          No decoy traps seen yet. Start the decoy service (<span className="font-mono">deception/decoy_service.py</span>{" "}
          on port 8081) to arm them.
        </p>
      ) : (
        <div className="grid gap-3 sm:grid-cols-2">
          {traps.map((trap) => {
            const isArmed = trap.status === "armed";
            return (
              <div
                key={trap.asset}
                className={`rounded-lg border p-3 ${isArmed ? "border-edge bg-hull/40" : "border-red/30 bg-red/5"}`}
              >
                <div className="mb-1 flex items-center justify-between gap-2">
                  <p className="text-[12px] font-semibold text-ice">{trap.name}</p>
                  <span
                    className={`flex items-center gap-1 rounded-md border px-1.5 py-0.5 text-[9px] font-bold tracking-wide ${
                      isArmed ? "border-emerald/40 bg-emerald/10 text-emerald" : "border-red/40 bg-red/10 text-red"
                    }`}
                  >
                    <span className={`h-1.5 w-1.5 rounded-full ${isArmed ? "bg-emerald" : "bg-red"}`} />
                    {isArmed ? "ARMED" : "OFFLINE"}
                  </span>
                </div>
                <p className="truncate font-mono text-[9px] text-fog/80" title={trap.url || trap.asset}>
                  {trap.url || trap.asset}
                </p>
                <dl className="mt-2 grid grid-cols-3 gap-2 text-[10px] text-fog">
                  <div>
                    <dt>Engagement</dt>
                    <dd className="font-mono text-sm text-ice">{trap.engagement}</dd>
                  </div>
                  <div>
                    <dt>Connections</dt>
                    <dd className="font-mono text-sm text-ice">{trap.connections}</dd>
                  </div>
                  <div>
                    <dt>Absorption</dt>
                    <dd className="font-mono text-sm text-amber">{trap.absorption}</dd>
                  </div>
                </dl>
                <Sparkline values={trap.series} stroke={isArmed ? "#22d3ee" : "#f87171"} />
                <p className="mt-1 text-[9px] text-fog/70">
                  {trap.last_seen_at ? `Last heartbeat: ${formatClock(trap.last_seen_at)}` : "No heartbeat received"}
                </p>
              </div>
            );
          })}
        </div>
      )}
      <p className="mt-3 text-[11px] text-fog">
        Counts come from captured events. The line shows interactions per minute, ending at the latest captured event.
      </p>
    </Panel>
  );
}

function AuditFeedCard({ feed }: { feed: FeedItem[] }) {
  return (
    <Panel>
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="font-display text-sm font-semibold tracking-[0.08em] text-ice">
          Live Activity &amp; Agent Audit Feed
        </h2>
        <span className="text-[10px] tracking-wider text-fog uppercase">latest {feed.length}</span>
      </div>
      {feed.length === 0 ? (
        <p className="text-sm text-fog">No agent activity yet. Run the simulated threat to start the workflow.</p>
      ) : (
        <ul className="space-y-2 font-mono text-[11px]">
          {feed.map((item, index) => (
            <li key={`${item.timestamp ?? "t"}-${index}`} className="flex gap-2">
              <span className="shrink-0 text-fog/80">{formatClock(item.timestamp)}</span>
              <span className="break-words text-ice/90">
                <span className="text-cyan">{item.agent}:</span> {item.summary}
              </span>
            </li>
          ))}
        </ul>
      )}
    </Panel>
  );
}

export default function DecisionHub({ incident, deciding, trapHealth, feed, onDecision }: Props) {
  return (
    <>
      <AlertCard incident={incident} />
      <ActionCard incident={incident} deciding={deciding} onDecision={onDecision} />
      <TrapHealthCard traps={trapHealth} />
      <AuditFeedCard feed={feed} />
    </>
  );
}
