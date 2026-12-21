import type { IncidentDetail } from "@/lib/api";
import { Panel, severityTextClass } from "./ui";

const STAGES = [
  { agent: "Sentinel Agent", title: "SENTINEL", base: "Traffic Monitored" },
  { agent: "Deception Agent", title: "DECEPTION", base: "Decoy Engaged" },
  { agent: "Investigator Agent", title: "INVESTIGATOR", base: "Timeline Formed" },
  { agent: "Intelligence Agent", title: "INTELLIGENCE", base: "Risk Analyzed" },
  { agent: "Defense Agent", title: "DEFENSE", base: "Countermeasure Staged" },
];

export default function AgentPipeline({ incident }: { incident: IncidentDetail | null }) {
  const trace = incident?.trace ?? [];

  return (
    <Panel>
      <div className="mb-3 flex items-center justify-between gap-2">
        <h2 className="font-display text-sm font-semibold tracking-[0.12em] uppercase">5-Agent Pipeline</h2>
        <span className="text-[10px] tracking-wider text-fog uppercase">LangGraph orchestration</span>
      </div>

      <ol className="flex flex-col gap-2 xl:flex-row xl:items-stretch">
        {STAGES.map((stage, index) => {
          const entry = trace.find((item) => item.agent === stage.agent);
          const done = Boolean(entry);
          const pendingDefense = stage.agent === "Defense Agent" && incident?.approval_status === "pending";

          let detail = done ? stage.base : "Idle";
          let detailTone = done ? "text-ice/90" : "text-fog/60";

          if (stage.agent === "Deception Agent" && done && incident) {
            detail = incident.deception?.interaction_count ? "Decoy Engaged" : "No Decoy Contact";
          }
          if (stage.agent === "Intelligence Agent" && done && incident) {
            detail = `Risk ${incident.risk?.score ?? "–"}/100 ${incident.risk?.severity ?? ""}`.trim();
            detailTone = severityTextClass(incident.risk?.severity);
          }
          if (stage.agent === "Defense Agent" && done && incident) {
            if (pendingDefense) detail = "Countermeasure Staged";
            else if (incident.approval_status === "approved") detail = "Approved";
            else if (incident.approval_status === "rejected") detail = "Dismissed";
            else detail = "Recommendation Ready";
            detailTone = pendingDefense ? "text-amber" : "text-ice/90";
          }

          const boxTone = pendingDefense
            ? "border-amber/60 bg-amber/10"
            : done
              ? "border-edge bg-hull/60"
              : "border-edge/60 bg-navy/40";

          return (
            <li key={stage.agent} className="flex flex-1 items-center gap-2">
              <div
                title={entry?.summary ?? "This stage did not run for the selected incident."}
                className={`flex h-full flex-1 flex-col items-center gap-1 rounded-lg border px-2 py-3 text-center ${boxTone}`}
              >
                <span className="text-[11px] font-bold tracking-wider text-ice">{stage.title}</span>
                <span className={`text-[10px] leading-tight ${detailTone}`}>{detail}</span>
              </div>
              {index < STAGES.length - 1 && (
                <span className="hidden text-fog/40 xl:inline" aria-hidden="true">
                  →
                </span>
              )}
            </li>
          );
        })}
      </ol>

      <p className="mt-3 text-[11px] text-fog">
        Hover a stage to see the agent summary. The Defense Agent recommends actions and never executes them.
      </p>
    </Panel>
  );
}
