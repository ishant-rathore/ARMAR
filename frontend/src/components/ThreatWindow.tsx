import type { IncidentDetail } from "@/lib/api";
import { Panel } from "./ui";

const DECOY_POSITIONS = [
  { x: 525, y: 135 },
  { x: 575, y: 235 },
  { x: 455, y: 282 },
];

// Attack paths: from the internet globe to the defense shield.
const ATTACK_PATHS = [
  "M182 118 C 236 82, 286 96, 312 128",
  "M196 152 C 238 140, 272 142, 292 152",
  "M178 208 C 232 222, 268 208, 292 188",
];

// Capture paths: from the shield into the decoy traps.
const CAPTURE_PATHS = [
  "M418 150 C 456 140, 486 137, 503 136",
  "M430 186 C 478 204, 520 224, 553 232",
  "M388 224 C 410 246, 426 264, 436 276",
];

export default function ThreatWindow({ incident }: { incident: IncidentDetail | null }) {
  const score = incident?.risk?.score ?? null;
  const severity = incident?.risk?.severity ?? null;
  const attackerIps = (incident?.intelligence?.indicators ?? [])
    .filter((item) => item.verdict === "malicious")
    .map((item) => item.value);
  const decoys = (incident?.deception?.decoy_resources ?? []).slice(0, 3);
  const fog = "#8ea3c0";

  return (
    <Panel className="bg-navy/70">
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="font-display text-sm font-semibold tracking-[0.12em] uppercase">
          3D Threat Deception &amp; Intercept Matrix
        </h2>
        <span className="text-[10px] tracking-wider text-fog uppercase">
          Animated illustration · values from selected incident
        </span>
      </div>

      <div className="overflow-hidden rounded-lg border border-edge/70 bg-[#081120]">
        <svg
          viewBox="0 0 660 330"
          role="img"
          aria-label="Animated illustration: attacks from the internet hit the ARMAR defense shield and are routed into decoy traps."
          className="h-auto w-full"
        >
          <defs>
            <pattern id="armar-grid" width="30" height="30" patternUnits="userSpaceOnUse">
              <path d="M30 0H0V30" fill="none" stroke="#12233d" strokeWidth="1" />
            </pattern>
            <radialGradient id="armar-globe" cx="40%" cy="35%" r="75%">
              <stop offset="0%" stopColor="#1e3a8a" stopOpacity="0.55" />
              <stop offset="100%" stopColor="#0b1a33" stopOpacity="0.9" />
            </radialGradient>
            <linearGradient id="armar-shield" x1="0" y1="0" x2="0" y2="1">
              <stop offset="0%" stopColor="#22d3ee" stopOpacity="0.45" />
              <stop offset="100%" stopColor="#0e7490" stopOpacity="0.25" />
            </linearGradient>
            <marker id="armar-arrow" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">
              <path d="M0 0 8 4 0 8z" fill="#f87171" />
            </marker>
            <marker id="armar-arrow-amber" markerWidth="8" markerHeight="8" refX="6" refY="4" orient="auto">
              <path d="M0 0 8 4 0 8z" fill="#fbbf24" />
            </marker>
            <filter id="armar-glow" x="-30%" y="-30%" width="160%" height="160%">
              <feGaussianBlur stdDeviation="4" result="blur" />
              <feMerge>
                <feMergeNode in="blur" />
                <feMergeNode in="SourceGraphic" />
              </feMerge>
            </filter>
            {/* Orbit path around the globe for a moving satellite dot. */}
            <path id="armar-orbit" d="M112 84 A88 88 0 1 1 111.9 84" fill="none" stroke="none" />
          </defs>

          {/* Drifting grid background */}
          <g className="armar-grid-drift" opacity="0.7">
            <rect x="0" y="-30" width="660" height="390" fill="url(#armar-grid)" />
          </g>

          {/* Internet globe */}
          <g>
            <circle cx="112" cy="172" r="88" fill="url(#armar-globe)" stroke="#2563eb" strokeOpacity="0.55" />
            <ellipse cx="112" cy="172" rx="88" ry="30" fill="none" stroke="#3b82f6" strokeOpacity="0.35" />
            <ellipse cx="112" cy="172" rx="88" ry="60" fill="none" stroke="#3b82f6" strokeOpacity="0.35" />
            <ellipse cx="112" cy="172" rx="30" ry="88" fill="none" stroke="#3b82f6" strokeOpacity="0.35" />
            <ellipse cx="112" cy="172" rx="60" ry="88" fill="none" stroke="#3b82f6" strokeOpacity="0.35" />
            <circle cx="150" cy="128" r="6" fill="#f87171" opacity="0.9" filter="url(#armar-glow)" className="armar-pulse" />
            <circle cx="86" cy="196" r="5" fill="#22d3ee" opacity="0.9" className="armar-pulse" />
            <circle r="3" fill="#93c5fd">
              <animateMotion dur="9s" repeatCount="indefinite">
                <mpath href="#armar-orbit" />
              </animateMotion>
            </circle>
            <text x="112" y="306" textAnchor="middle" fill={fog} fontSize="10" letterSpacing="1.5">
              INTERNET
            </text>
          </g>

          {/* Attack paths: flowing dashes plus moving packets */}
          {ATTACK_PATHS.map((d, index) => (
            <g key={d}>
              <path
                id={`armar-attack-${index}`}
                d={d}
                fill="none"
                stroke="#f87171"
                strokeWidth="2"
                strokeDasharray="6 6"
                strokeLinecap="round"
                markerEnd="url(#armar-arrow)"
                className="armar-flow"
              />
              <circle r="3" fill="#fecaca" filter="url(#armar-glow)">
                <animateMotion dur={`${2 + index * 0.45}s`} repeatCount="indefinite">
                  <mpath href={`#armar-attack-${index}`} />
                </animateMotion>
              </circle>
            </g>
          ))}

          {/* Defense shield */}
          <g filter="url(#armar-glow)">
            <path
              d="M360 70 L440 96 V168 C440 220 405 252 360 270 C315 252 280 220 280 168 V96 Z"
              fill="url(#armar-shield)"
              stroke="#67e8f9"
              strokeWidth="2.5"
            />
          </g>
          <path
            d="M360 94 L418 112 V168 C418 204 394 228 360 242 C326 228 302 204 302 168 V112 Z"
            fill="none"
            stroke="#67e8f9"
            strokeOpacity="0.55"
            strokeWidth="1.5"
          />
          <circle cx="360" cy="170" r="55" fill="none" stroke="#67e8f9" strokeOpacity="0.12" />
          <circle cx="360" cy="170" r="40" fill="none" stroke="#67e8f9" strokeOpacity="0.35" className="armar-pulse" />

          {/* Rotating radar sweep */}
          <g className="armar-scan" aria-hidden="true">
            <path d="M360 170 L360 128 A42 42 0 0 1 397 150 Z" fill="#67e8f9" opacity="0.22" />
          </g>

          <circle cx="360" cy="170" r="27" fill="none" stroke="#f87171" strokeOpacity="0.55" />
          <circle cx="360" cy="170" r="15" fill="#f87171" opacity="0.85" className="armar-pulse" />

          {/* Intercept status box */}
          <g>
            <rect x="440" y="14" width="204" height="88" rx="10" fill="#1a0f16" stroke="#f87171" strokeOpacity="0.7" />
            <text x="454" y="36" fill="#f87171" fontSize="11" fontWeight="700" letterSpacing="0.6">
              {incident ? "ATTACK INTERCEPTED" : "NO INCIDENT SELECTED"}
            </text>
            {incident ? (
              <>
                <text x="454" y="56" fill="#f1f5fb" fontSize="11" fontWeight="600">
                  Risk {score}/100 · {severity ?? "Unscored"}
                </text>
                <text x="454" y="73" fill={fog} fontSize="9.5" fontFamily="monospace">
                  Attacker IP: {attackerIps.length > 0 ? attackerIps.join(", ").slice(0, 26) : "not listed"}
                </text>
                <text x="454" y="89" fill={fog} fontSize="9" fontFamily="monospace">
                  Status: {incident.status}
                </text>
              </>
            ) : (
              <text x="454" y="62" fill={fog} fontSize="10">
                Run the simulated threat to see data here.
              </text>
            )}
          </g>

          {/* Decoy resources and capture paths */}
          {decoys.map((name, index) => {
            const position = DECOY_POSITIONS[index];
            return (
              <g key={name}>
                <path
                  id={`armar-capture-${index}`}
                  d={CAPTURE_PATHS[index]}
                  fill="none"
                  stroke="#fbbf24"
                  strokeOpacity="0.9"
                  strokeWidth="1.8"
                  strokeDasharray="5 6"
                  markerEnd="url(#armar-arrow-amber)"
                  className="armar-flow"
                />
                <circle r="2.5" fill="#fde68a">
                  <animateMotion dur={`${2.6 + index * 0.5}s`} repeatCount="indefinite">
                    <mpath href={`#armar-capture-${index}`} />
                  </animateMotion>
                </circle>
                <g transform={`translate(${position.x} ${position.y})`} className="armar-pulse">
                  <polygon
                    points="22,0 11,19 -11,19 -22,0 -11,-19 11,-19"
                    fill="#fbbf24"
                    fillOpacity="0.14"
                    stroke="#fbbf24"
                    strokeWidth="1.6"
                  />
                  <polygon
                    points="11,0 5.5,9.5 -5.5,9.5 -11,0 -5.5,-9.5 5.5,-9.5"
                    fill="#fbbf24"
                    fillOpacity="0.35"
                  />
                </g>
                <text
                  x={position.x}
                  y={position.y + 38}
                  textAnchor="middle"
                  fill="#fbbf24"
                  fontSize="9.5"
                  fontFamily="monospace"
                >
                  {name}
                </text>
              </g>
            );
          })}
          {decoys.length === 0 && (
            <text x="530" y="180" textAnchor="middle" fill={fog} fontSize="10">
              No decoy interaction in this incident.
            </text>
          )}
        </svg>
      </div>
    </Panel>
  );
}
