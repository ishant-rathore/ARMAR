import type { ReactNode } from "react";

export function Panel({ children, className = "" }: { children: ReactNode; className?: string }) {
  return <section className={`rounded-xl border border-edge/70 bg-navy/70 p-4 ${className}`}>{children}</section>;
}

const SEVERITY_BADGES: Record<string, string> = {
  Critical: "border-red/50 bg-red/15 text-red",
  High: "border-amber/50 bg-amber/10 text-amber",
  Medium: "border-cyan/40 bg-cyan/10 text-cyan",
  Low: "border-emerald/40 bg-emerald/10 text-emerald",
};

export function severityBadgeClass(severity?: string | null): string {
  return SEVERITY_BADGES[severity ?? ""] ?? "border-edge bg-hull text-fog";
}

export function severityTextClass(severity?: string | null): string {
  if (severity === "Critical" || severity === "High") return "text-red";
  if (severity === "Medium") return "text-amber";
  if (severity === "Low") return "text-emerald";
  return "text-fog";
}
