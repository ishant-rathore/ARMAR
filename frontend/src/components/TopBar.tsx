"use client";

type Props = {
  online: boolean;
  trapsArmed: number;
  trapsTotal: number;
  busy: boolean;
  onSimulate: () => void;
};

export default function TopBar({ online, trapsArmed, trapsTotal, busy, onSimulate }: Props) {
  return (
    <header className="flex flex-wrap items-center justify-between gap-3 border-b border-edge/70 bg-navy/50 px-4 py-3 lg:px-5">
      <div className="flex items-center gap-3">
        <svg viewBox="0 0 40 44" className="h-10 w-9 text-cyan" aria-hidden="true">
          <path
            d="M20 2 5 7v13c0 10 6.4 17.3 15 20 8.6-2.7 15-10 15-20V7z"
            fill="none"
            stroke="currentColor"
            strokeWidth="2.4"
          />
          <path
            d="m13 21 5 5 9-10"
            fill="none"
            stroke="currentColor"
            strokeWidth="3"
            strokeLinecap="round"
            strokeLinejoin="round"
          />
        </svg>
        <div>
          <p className="font-display text-xl leading-none font-bold tracking-wide">ARMAR</p>
          <p className="mt-1 text-[9px] font-medium tracking-[0.18em] text-fog uppercase">
            Advanced Cyber Deception &amp; Active Defense Platform
          </p>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <span
          className={`flex items-center gap-2 rounded-lg border px-3 py-1.5 text-[11px] font-semibold tracking-wide ${
            online ? "border-emerald/40 bg-emerald/10 text-emerald" : "border-red/40 bg-red/10 text-red"
          }`}
        >
          <span className={`h-1.5 w-1.5 rounded-full ${online ? "bg-emerald" : "bg-red"}`} />
          {online ? "SYSTEM ACTIVE" : "API OFFLINE"}
        </span>

        <span
          title="The workflow has five agents. All five are ready."
          className="rounded-lg border border-edge bg-hull/60 px-3 py-1.5 text-[11px] font-semibold tracking-wide text-ice/90"
        >
          5/5 AGENTS OPERATIONAL
        </span>

        <span
          title="Decoy traps that sent a heartbeat in the last 30 seconds. Start the decoy service on port 8081 to arm them."
          className={`rounded-lg border px-3 py-1.5 text-[11px] font-semibold tracking-wide ${
            trapsArmed > 0
              ? "border-emerald/40 bg-emerald/10 text-emerald"
              : "border-edge bg-hull/60 text-fog"
          }`}
        >
          {trapsArmed}/{trapsTotal} DECOY TRAPS ARMED
        </span>

        <button
          type="button"
          onClick={onSimulate}
          disabled={busy}
          title="Runs the built-in simulated events. This is not live traffic."
          className="rounded-lg bg-cyan px-4 py-1.5 text-[11px] font-bold tracking-wide text-abyss transition-colors hover:bg-cyan/85 disabled:opacity-50"
        >
          {busy ? "RUNNING AGENTS..." : "SIMULATE LIVE THREAT"}
        </button>

        <span className="flex items-center gap-2 rounded-lg border border-edge bg-hull/60 px-3 py-1.5">
          <span className="flex h-6 w-6 items-center justify-center rounded-full bg-hull text-[10px] font-bold text-cyan">
            AN
          </span>
          <span className="text-[11px] leading-tight">
            <span className="block font-semibold">Analyst</span>
            <span className="block text-[9px] text-fog">auth off</span>
          </span>
        </span>
      </div>
    </header>
  );
}
