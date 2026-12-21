# ARMAR — UI/UX Design System V1.1 (Navy + Cyan)

Source: second team design sheet (dark navy dashboard with cyan accents). V1.1 replaces the
V1.0 black/red/green palette and the V1.0 sidebar layout. If a newer sheet appears, the newest
sheet wins. Update this file and the tokens in `frontend/src/app/globals.css` together.

## Color tokens

| Token | Hex | Use |
|---|---|---|
| `abyss` | `#070C18` | App background |
| `navy` | `#0D1729` | Panels and cards |
| `hull` | `#12203A` | Raised surfaces, pills, inputs |
| `edge` | `#1F3352` | Borders and dividers |
| `ice` | `#F1F5FB` | Primary text |
| `fog` | `#8EA3C0` | Secondary text and labels |
| `cyan` | `#22D3EE` | Primary accent, active nav, main button |
| `red` | `#F87171` | Critical/high alerts, attack paths, approve button |
| `emerald` | `#34D399` | Healthy, online, approved |
| `amber` | `#FBBF24` | Pending approval, decoy nodes, defense stage |

## Typography

| Font | Role |
|---|---|
| Geist | Headings and branding |
| Inter | Interface text |
| JetBrains Mono | IPs, IDs, scores, logs, timestamps |

## Layout

- Top bar: ARMAR shield logo and tagline, status pills (system state, agents, decoy traps),
  "SIMULATE LIVE THREAT" button, analyst chip.
- Left sidebar: Overview, Deception Traps, Agent Workspace, Incident Timeline, Defense Controls,
  Reports & Audit. Only Overview exists in this skeleton; the other items are placeholders.
- Left column: "Live Active Defense & 3D Threat Window" (threat matrix illustration),
  "5-Agent Pipeline", "Incident Queue".
- Right column: "Operational Control & Decision Hub" — incident alert, human-in-the-loop action
  card (Approve / Dismiss), Deception Trap Health, Live Activity & Agent Audit Feed.

## Rules for honesty in the UI

- Top-bar pills show real values. The decoy pill shows armed traps from real heartbeats
  (`armed/total`), not a made-up number.
- The "SIMULATE LIVE THREAT" button runs built-in simulated events. It is not live traffic.
  Real events come from the decoy service on port 8081.
- The threat matrix is an animated illustration. The numbers and decoy names inside it come
  from the selected incident. Motion stops when the system asks for reduced motion.
- Approve and Dismiss only record the analyst decision. No defensive action is executed.

## Severity tones

| Severity | Score | Tone |
|---|---|---|
| Critical | 80–100 | Red |
| High | 60–79 | Red |
| Medium | 30–59 | Amber |
| Low | 0–29 | Emerald |

## Superseded V1.0 tokens (kept for reference)

Obsidian Black `#0A0A0A`, Pure White `#FFFFFF`, Graphite Gray `#171717`, Carbon Gray `#262626`,
Muted Gray `#A3A3A3`, Threat Red `#EF4444`, Defense Green `#22C55E`.
