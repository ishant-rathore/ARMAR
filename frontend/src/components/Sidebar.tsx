"use client";

import type { ReactNode } from "react";

const ICONS: Record<string, ReactNode> = {
  home: <path d="M3 10.5 12 3l9 7.5V21h-6v-6H9v6H3z" />,
  trap: (
    <>
      <circle cx="12" cy="12" r="8" />
      <circle cx="12" cy="12" r="3" />
      <path d="M12 2v3M12 19v3M2 12h3M19 12h3" />
    </>
  ),
  agents: (
    <>
      <circle cx="9" cy="8" r="3" />
      <path d="M3 20c0-3 2.5-5 6-5s6 2 6 5" />
      <circle cx="17" cy="9" r="2" />
      <path d="M15 20c0-2 1-3.5 3-3.5s3 1.5 3 3.5" />
    </>
  ),
  clock: (
    <>
      <circle cx="12" cy="12" r="9" />
      <path d="M12 7v5l3 2" />
    </>
  ),
  shield: (
    <>
      <path d="M12 3 4 6v6c0 4.5 3.4 7.8 8 9 4.6-1.2 8-4.5 8-9V6z" />
      <path d="m9 12 2 2 4-4" />
    </>
  ),
  doc: (
    <>
      <path d="M6 3h9l4 4v14H6z" />
      <path d="M14 3v5h5M9 13h6M9 17h6" />
    </>
  ),
};

const NAV: { label: string; icon: ReactNode; active?: boolean }[] = [
  { label: "Overview", icon: ICONS.home, active: true },
  { label: "Deception Traps", icon: ICONS.trap },
  { label: "Agent Workspace", icon: ICONS.agents },
  { label: "Incident Timeline", icon: ICONS.clock },
  { label: "Defense Controls", icon: ICONS.shield },
  { label: "Reports & Audit", icon: ICONS.doc },
];

export default function Sidebar({ online }: { online: boolean }) {
  return (
    <aside className="hidden w-56 shrink-0 flex-col border-r border-edge/70 bg-navy/40 px-3 py-5 lg:flex">
      <p className="mb-2 px-3 text-[10px] font-semibold uppercase tracking-[0.2em] text-fog/70">
        Workspace
      </p>
      <nav className="flex flex-col gap-1 text-sm">
        {NAV.map((item) =>
          item.active ? (
            <span
              key={item.label}
              className="flex items-center gap-3 rounded-lg border-l-2 border-cyan bg-cyan/10 px-3 py-2 font-medium text-cyan"
            >
              <svg
                viewBox="0 0 24 24"
                className="h-4 w-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                {item.icon}
              </svg>
              {item.label}
            </span>
          ) : (
            <span
              key={item.label}
              aria-disabled="true"
              title="Planned page. Not built in this skeleton."
              className="flex cursor-not-allowed items-center gap-3 rounded-lg px-3 py-2 text-fog/70"
            >
              <svg
                viewBox="0 0 24 24"
                className="h-4 w-4"
                fill="none"
                stroke="currentColor"
                strokeWidth="1.8"
                strokeLinecap="round"
                strokeLinejoin="round"
                aria-hidden="true"
              >
                {item.icon}
              </svg>
              {item.label}
            </span>
          ),
        )}
      </nav>
      <div className="mt-auto flex items-center gap-2 px-3 pt-6 text-xs text-fog">
        <span className={`h-2 w-2 rounded-full ${online ? "bg-emerald" : "bg-red"}`} />
        {online ? "Defense Operational" : "API Offline"}
      </div>
    </aside>
  );
}
