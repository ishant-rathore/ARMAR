"use client";

import { useMemo, useState } from "react";
import type { DecoyTrap, IncidentDetail } from "@/lib/api";

// Illustrative lab/replay coordinate mapping for RFC 5737 & private IPs (never claims live GeoIP).
const ORIGIN_ANCHORS: { x: number; y: number; label: string }[] = [
  { x: 185, y: 122, label: "US-East Lab Probe" },
  { x: 268, y: 245, label: "BR-South Lab Node" },
  { x: 472, y: 112, label: "EU-Central Relay" },
  { x: 525, y: 225, label: "AF-East Probe" },
  { x: 675, y: 158, label: "AP-East Origin" },
];

const DECOY_HUB = { x: 465, y: 124, label: "HONEYPOT CORE" };
const DECOY_NODES = [
  { x: 695, y: 154, asset: "decoy-admin-portal", label: "HONEYPOT PORTAL 04" },
  { x: 752, y: 128, asset: "decoy-db", label: "DECOY DATABASE" },
  { x: 545, y: 218, asset: "decoy-ssh", label: "COWRIE SSH DECOY" },
];

function hashIp(ip: string): number {
  let h = 0;
  for (let i = 0; i < ip.length; i += 1) {
    h = (h * 31 + ip.charCodeAt(i)) % 10000;
  }
  return h;
}

export default function DeceptionMap({
  incident,
  traps,
  sourceMode,
}: {
  incident: IncidentDetail | null;
  traps: DecoyTrap[];
  sourceMode: string;
}) {
  const [hovered, setHovered] = useState<{ ip: string; asset: string; count: number; label: string } | null>(null);

  const routes = useMemo(() => {
    const events = incident?.raw_events ?? [];
    const grouped = new Map<string, { ip: string; asset: string; count: number; isDecoy: boolean }>();
    for (const ev of events) {
      const ip = ev.source_ip || "unknown";
      const asset = ev.asset || "decoy-admin-portal";
      const key = `${ip}->${asset}`;
      const isDecoy = asset.startsWith("decoy-") || Boolean(ev.event_type?.startsWith("decoy_"));
      const cur = grouped.get(key) ?? { ip, asset, count: 0, isDecoy };
      cur.count += 1;
      cur.isDecoy = cur.isDecoy || isDecoy;
      grouped.set(key, cur);
    }

    const list = Array.from(grouped.values()).slice(0, 6);
    if (list.length === 0) {
      return [];
    }
    return list.map((item, idx) => {
      const origin = ORIGIN_ANCHORS[(hashIp(item.ip) + idx) % ORIGIN_ANCHORS.length];
      const target = DECOY_NODES.find((n) => n.asset === item.asset) ?? DECOY_NODES[idx % DECOY_NODES.length];
      return { ...item, origin, target };
    });
  }, [incident]);

  const armedCount = traps.filter((t) => t.status === "armed").length;

  return (
    <div className="cmd-card relative flex h-full min-h-[290px] flex-col overflow-hidden rounded-xl p-3.5">
      <div className="mb-2 flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="font-display text-xs font-bold tracking-[0.14em] text-ice uppercase">
            Live Deception Map &amp; Attack Origins
          </h2>
          <p className="mt-0.5 font-mono text-[10px] text-fog">
            Illustrative {sourceMode.toUpperCase()} coordinates · synthetic lab telemetry
          </p>
        </div>
        <div className="text-right font-mono text-[10px] leading-tight">
          <div className="flex items-center justify-end gap-1.5 text-mint">
            <span className="h-1.5 w-1.5 rounded-full bg-emerald-bright armar-pulse" />
            Isolated Decoy Active ({armedCount}/{traps.length || 3})
          </div>
          <div className="text-fog">Honeypot Trapping Active</div>
        </div>
      </div>

      <div className="relative flex-1 overflow-hidden rounded-lg border border-edge/60 bg-[#04110e]">
        <svg viewBox="0 0 880 310" className="h-full w-full" role="img" aria-label="Deception routing map">
          <defs>
            <radialGradient id="mapGlow" cx="52%" cy="44%" r="55%">
              <stop offset="0%" stopColor="rgba(16,185,129,0.22)" />
              <stop offset="100%" stopColor="rgba(4,17,14,0)" />
            </radialGradient>
            <pattern id="mapDots" width="12" height="12" patternUnits="userSpaceOnUse">
              <circle cx="1.5" cy="1.5" r="0.8" fill="rgba(52,211,153,0.12)" />
            </pattern>
            <linearGradient id="arcAmber" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#ef4444" />
              <stop offset="55%" stopColor="#f59e0b" />
              <stop offset="100%" stopColor="#34d399" />
            </linearGradient>
            <linearGradient id="arcEmerald" x1="0%" y1="0%" x2="100%" y2="0%">
              <stop offset="0%" stopColor="#f59e0b" />
              <stop offset="100%" stopColor="#34d399" />
            </linearGradient>
          </defs>

          <rect width="880" height="310" fill="url(#mapGlow)" />
          <rect width="880" height="310" fill="url(#mapDots)" />

          {/* Simplified stylized world continent silhouettes */}
          <g fill="#0c2c25" stroke="#1d6554" strokeWidth="1" opacity="0.92">
            {/* North America */}
            <path d="M90,52 L225,45 L258,72 L245,108 L212,135 L186,158 L166,182 L145,172 L128,136 L98,108 L78,78 Z" />
            {/* Greenland */}
            <path d="M270,22 L322,20 L338,48 L302,64 L274,45 Z" />
            {/* South America */}
            <path d="M208,186 L252,188 L286,214 L276,254 L248,292 L228,288 L218,248 L200,214 Z" />
            {/* Europe */}
            <path d="M402,62 L462,48 L508,66 L502,102 L476,120 L438,118 L412,104 L396,86 Z" />
            {/* Africa */}
            <path d="M412,126 L486,128 L528,158 L522,196 L496,246 L468,266 L444,234 L426,188 L404,160 Z" />
            {/* Asia */}
            <path d="M510,56 L622,42 L742,58 L774,98 L738,138 L698,162 L646,178 L602,162 L552,158 L516,126 Z" />
            {/* India / SE Asia */}
            <path d="M610,162 L644,162 L636,204 L616,196 Z" />
            <path d="M674,168 L718,176 L724,204 L682,198 Z" />
            {/* Australia */}
            <path d="M708,218 L786,218 L804,252 L772,276 L724,268 L702,244 Z" />
          </g>

          {/* Baseline ambient routes so the map feels alive even before clicking Simulate */}
          {routes.length === 0 && (
            <g opacity="0.45">
              <path
                d={`M185,122 Q325,52 ${DECOY_HUB.x},${DECOY_HUB.y}`}
                fill="none"
                stroke="url(#arcEmerald)"
                strokeWidth="1.6"
                strokeDasharray="6 6"
                className="armar-flow"
              />
              <path
                d={`M${DECOY_HUB.x},${DECOY_HUB.y} Q585,68 695,154`}
                fill="none"
                stroke="#34d399"
                strokeWidth="1.6"
                strokeDasharray="6 6"
                className="armar-flow"
              />
            </g>
          )}

          {/* Active incident diversion arcs */}
          {routes.map((r, i) => {
            const c1x = (r.origin.x + DECOY_HUB.x) / 2;
            const c1y = Math.min(r.origin.y, DECOY_HUB.y) - (38 + (i % 3) * 14);
            const c2x = (DECOY_HUB.x + r.target.x) / 2;
            const c2y = Math.min(DECOY_HUB.y, r.target.y) - (26 + (i % 2) * 18);
            const stroke = r.isDecoy ? "url(#arcEmerald)" : "url(#arcAmber)";
            return (
              <g
                key={`${r.ip}-${r.asset}-${i}`}
                onMouseEnter={() => setHovered({ ip: r.ip, asset: r.asset, count: r.count, label: r.origin.label })}
                onMouseLeave={() => setHovered(null)}
                className="cursor-pointer"
              >
                <path
                  d={`M${r.origin.x},${r.origin.y} Q${c1x},${c1y} ${DECOY_HUB.x},${DECOY_HUB.y}`}
                  fill="none"
                  stroke={stroke}
                  strokeWidth="2.2"
                  strokeOpacity="0.9"
                  strokeDasharray="7 5"
                  className="armar-flow"
                />
                <path
                  d={`M${DECOY_HUB.x},${DECOY_HUB.y} Q${c2x},${c2y} ${r.target.x},${r.target.y}`}
                  fill="none"
                  stroke="#34d399"
                  strokeWidth="2"
                  strokeOpacity="0.85"
                  strokeDasharray="6 5"
                  className="armar-flow"
                />
                {/* Origin marker */}
                <circle cx={r.origin.x} cy={r.origin.y} r="10" fill="none" stroke="#ef4444" strokeWidth="1.2" className="armar-ping-soft" />
                <circle cx={r.origin.x} cy={r.origin.y} r="5.5" fill={r.isDecoy ? "#f59e0b" : "#ef4444"} stroke="#04110e" strokeWidth="1.5" />
                <text x={r.origin.x} y={r.origin.y + 18} textAnchor="middle" fill="#fbbf24" fontSize="9" fontFamily="monospace">
                  {r.ip}
                </text>
              </g>
            );
          })}

          {/* Central interception / routing node */}
          <circle cx={DECOY_HUB.x} cy={DECOY_HUB.y} r="16" fill="rgba(245,158,11,0.16)" stroke="#fbbf24" strokeWidth="1.4" className="armar-pulse" />
          <circle cx={DECOY_HUB.x} cy={DECOY_HUB.y} r="6.5" fill="#fbbf24" stroke="#04110e" strokeWidth="1.5" />

          {/* Decoy target shield nodes */}
          {DECOY_NODES.map((node) => (
            <g key={node.asset}>
              <circle cx={node.x} cy={node.y} r="14" fill="rgba(16,185,129,0.15)" stroke="#34d399" strokeWidth="1.2" />
              <path
                d={`M${node.x},${node.y - 7} L${node.x + 6},${node.y - 4} L${node.x + 5},${node.y + 3} L${node.x},${node.y + 7} L${node.x - 5},${node.y + 3} L${node.x - 6},${node.y - 4} Z`}
                fill="#10b981"
                stroke="#ecfdf5"
                strokeWidth="0.8"
              />
            </g>
          ))}
        </svg>

        {/* Callout badge matching reference screenshot */}
        <div className="pointer-events-none absolute right-3 bottom-3 rounded-md border border-emerald/60 bg-[#051a15]/92 px-2.5 py-1.5 backdrop-blur-sm cmd-glow-emerald">
          <div className="font-mono text-[9px] tracking-widest text-fog uppercase">Decoy Diversion</div>
          <div className="font-display text-[11px] font-bold tracking-wider text-mint">
            {incident?.deception?.decoy_resources?.[0]?.toUpperCase() ?? "HONEYPOT PORTAL 04"}
          </div>
        </div>

        {/* Hover tooltip */}
        {hovered && (
          <div className="pointer-events-none absolute left-3 bottom-3 rounded-md border border-amber/60 bg-[#071813]/95 px-2.5 py-1.5 font-mono text-[10px]">
            <div className="font-bold text-amber-bright">{hovered.ip} → {hovered.asset}</div>
            <div className="text-fog">{hovered.label} · {hovered.count} event(s)</div>
          </div>
        )}
      </div>
    </div>
  );
}
