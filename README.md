# ARMAR — Advanced Cyber Deception & Active Defense Platform

**HACKOCOLYPSE 3.0 · DECEIVE. DETECT. DEFEND.**

This repository contains the project skeleton for the ARMAR hackathon MVP:

| Folder | Purpose |
|---|---|
| `backend/` | Python / FastAPI API, LangGraph five-agent workflow, SQLite storage, risk scoring, Gemini analysis |
| `test-lab/` | **Intentionally vulnerable** target website (port 3001), synthetic data only |
| `deception/` | Isolated decoy service (fake admin portal, fake database API, SSH banner trap) |
| `frontend/` | Next.js + Tailwind dashboard (ARMAR design system) |
| `docs/` | Project documents, including `UI_DESIGN_SYSTEM.md` |
| `VULNERABILITY_REPORT.md` | All 10 lab vulnerabilities: OWASP, root cause, detection, remediation, status |
| `SECURITY_ARCHITECTURE.md` | Components, data flow, trust boundaries, governance controls |
| `TESTING_REPORT.md` | Checks run, results, and what was not verified |
| `docker-compose.yml` | Runs backend, test lab, decoy service and frontend together |

## Current status

This is a **working prototype**, not a finished product.

Implemented (hackathon modules A–J):

- **Module A — Vulnerable lab** (`test-lab/`, port 3001): home, register, login, admin,
  search, contact, profile, upload, API endpoints, SQLite records. 10 controlled
  vulnerabilities with a warning banner. No command execution, no host file reads,
  no disk-stored uploads. See `VULNERABILITY_REPORT.md`.
- **Module B — Connected websites**: top-right Assets icon opens the website panel
  (status, monitoring, last heartbeat, detected threats). Add Website runs a real
  `/armar/health` reachability check. Real lab heartbeats mark the site connected.
- **Module C — Real-time telemetry**: lab middleware pushes real HTTP events to
  `POST /api/events/ingest`; WebSocket `/ws/incidents` updates the dashboard.
- **Module D — Five agents**: Sentinel, Deception, Investigator, Intelligence, Defense.
  Every agent trace entry now stores `status`, `duration_ms`, `started_at`, `timestamp`.
- **Module E — Gemini**: Settings → AI Configuration (encrypted key, masked, test
  connection, model select). Schema-validated Gemini analysis runs after the agent
  pipeline (classification, timeline, risk, recommendations, report narrative).
  Without a key the incident records an explicit `unavailable` status.
- **Module F — Red Team Lab**: nav item "Red Team Lab", 9 allowlisted tests locked to
  `http://localhost:3001`, results verified against stored backend evidence.
- **Module G — Dashboard**: Command Center, Threat Feed, Investigations, Agents, Honeypots,
  Red Team Lab, Learning, Risk Policy, Approvals, Reports, Audit, Settings.
- **Module H — Learning**: analyst feedback + versioned rule proposals with admin approval.
- **Module I — Governance**: RBAC, audit log, redaction, human approval, lab-only enforcement.

Previous skeleton notes:

- FastAPI app with health check, incident routes and a WebSocket channel.
- LangGraph workflow with five agents: Sentinel, Deception, Investigator, Intelligence, Defense.
- Shared incident state with an agent trace.
- Rule-based (deterministic) prototype logic in each agent.
- Explainable 0–100 risk score with a per-factor breakdown.
- SQLite persistence of every incident and its full agent state.
- Simulated incident endpoint for end-to-end testing.
- Real decoy service (`deception/decoy_service.py`) with three traps: fake admin portal,
  fake customer database API, and a banner-only SSH listener. Synthetic credentials and
  synthetic data only.
- Live event ingestion (`POST /api/events/ingest`, protected by `X-Decoy-Key`). Events from the
  same source IP join one open incident, and the five agents run again on every new event.
- Trap registry with heartbeats (`POST /api/decoys/heartbeat`, `GET /api/decoys`) and real trap
  health: armed/offline status, engagement, connections, absorption, per-minute activity.
- Next.js dashboard that follows `docs/UI_DESIGN_SYSTEM.md` (V1.1): animated threat matrix,
  5-agent pipeline, incident alert, Approve/Dismiss decision buttons, trap health, incident
  queue, audit feed, and live updates over WebSocket.
- Human approval endpoint: records the analyst decision on an incident. No action is executed.
- The Overview page is the only page. Other sidebar items are placeholders.

Not implemented yet (clearly marked in code where relevant):

- Live network monitoring (Scapy) and Wazuh integration. Only the decoy traps capture events.
- Decoy service authentication beyond the shared decoy key, and network isolation beyond Docker.
- Real threat intelligence feeds. The indicator list is a local sample.
- LLM calls (the OpenAI key is optional; no agent calls an LLM yet).
- Execution of defensive actions. The Defense Agent only **recommends** actions.
- Authentication and role-based access control.
- PostgreSQL (SQLite only for now).
- MITRE ATT&CK mapping uses a small rule table, not a full knowledge base.

## Quick start (local)

### Backend

```bash
cd backend
python -m venv .venv
source .venv/Scripts/activate      # Git Bash on Windows
pip install -r requirements.txt
cp ../.env.example ../.env
uvicorn app.main:app --reload --host 127.0.0.1 --port 8000
```

API docs: http://127.0.0.1:8000/docs

Run tests:

```bash
cd backend
pytest -q
```

### Frontend

```bash
cd frontend
npm install
npm run dev
```

Dashboard: http://localhost:3000 (set `NEXT_PUBLIC_API_URL` if the API is not on `http://127.0.0.1:8000`).

If `next build` fails with "not a valid Win32 application" for `@next/swc-win32-x64-msvc`, the SWC
binary download was incomplete. Run `npm install` again in `frontend/`.

### Vulnerability Testing Lab (dummy target, port 3001)

```bash
cd test-lab
pip install -r requirements.txt
uvicorn app:app --host 127.0.0.1 --port 3001
```

Or with the backend virtualenv: `../backend/.venv/Scripts/python.exe -m uvicorn app:app --host 127.0.0.1 --port 3001`
(this needs `python-multipart`, which is in `test-lab/requirements.txt`).

Open http://localhost:3001 . The lab sends heartbeats and events to `ARMAR_API_URL`
(default `http://127.0.0.1:8000`). Then in the dashboard: Assets → Verify Connection →
Red Team Lab → Run Test.

### Decoy service (real honeypot)

```bash
cd deception
../backend/.venv/Scripts/python.exe -m uvicorn decoy_service:app --host 127.0.0.1 --port 8081
```

Or with its own environment: `pip install -r requirements.txt` and `uvicorn decoy_service:app --host 127.0.0.1 --port 8081`.

Traps:

- Admin Portal: http://127.0.0.1:8081/portal (synthetic credentials `admin` / `armar-demo-2026`)
- Decoy Database API: http://127.0.0.1:8081/db/api/customers
- SSH Endpoint: TCP port 2222 (banner-only listener)

The decoy service sends a heartbeat every 10 seconds and posts every captured event to the API.
Set `ARMAR_DECOY_KEY` in `.env` to change the shared key (default `armar-local-decoy-key`).

### Docker Compose

```bash
docker compose up --build
```

## Try the live decoy workflow

With the backend and decoy service running, open http://127.0.0.1:8081/portal and try to log in.
Each action becomes a real captured event:

1. Opening the portal records `decoy_portal_view`.
2. A failed login records `decoy_login_attempt`.
3. `admin` / `armar-demo-2026` records `decoy_login_success` and opens the fake dashboard.
4. `/db/api/customers` records `decoy_data_access`.
5. A connection to port 2222 records `decoy_ssh_connect`.

Events from the same source IP join one open incident. The five agents run again on every event,
so the risk score, pipeline and audit feed in the dashboard update live over WebSocket.

## Try the simulated workflow

With the backend running:

```bash
curl -X POST http://127.0.0.1:8000/api/incidents/simulate
```

This sends a set of **simulated** security events (documentation IP range 203.0.113.0/24) through the
LangGraph workflow and stores the result. Then open:

- `GET /api/incidents` — list all incidents
- `GET /api/incidents/{id}` — full agent state, trace, risk breakdown and report
- `POST /api/incidents/{id}/approval` — body `{"decision": "approve"}` or `{"decision": "reject"}`.
  Only works while the incident is `pending_approval`. Records the decision; executes nothing.
- `POST /api/events/ingest` — live decoy events. Needs header `X-Decoy-Key`.
- `POST /api/decoys/heartbeat` — decoy service heartbeat. Needs header `X-Decoy-Key`.
- `GET /api/decoys` — trap status and health counts.

## Gemini API key

Option 1: `.env` → `GEMINI_API_KEY=...` (see `.env.example`).
Option 2: dashboard → Settings → AI Configuration → paste key → Save → Test Connection.
The key is encrypted with Fernet in the backend database and never returned to the browser.

## Workflow

```
Security events
   -> Sentinel Agent      (monitoring + detection)
   -> Deception Agent     (decoy interaction capture)
   -> Investigator Agent  (timeline + MITRE technique mapping)
   -> Intelligence Agent  (IOC enrichment + risk score)
   -> Defense Agent       (recommended actions + report)
   -> Approval gate       (sets status to pending_approval when needed)
```

## Risk score

Each factor is normalized to 0–1 and multiplied by a weight. Weights sum to 100.

| Factor | Weight |
|---|---|
| Interaction frequency | 10 |
| Authentication failures | 15 |
| Suspicious behavioral patterns | 15 |
| Access to deceptive resources | 25 |
| Threat intelligence indicators | 20 |
| Asset criticality | 10 |
| Potential impact | 5 |

Severity bands: 0–29 Low, 30–59 Medium, 60–79 High, 80–100 Critical.
Every score in the API includes the full breakdown (`risk.breakdown`).

## Next steps (suggested order)

1. Audit log table for decisions and agent actions. Decisions are stored on the incident for now.
2. Defense action executor behind the approval gate, with allowlisted, reversible actions.
3. Real threat intelligence feed to replace the local sample indicator list.
4. Optional LLM use in Investigator and Defense report writing, with prompt-injection guards.
5. Remaining dashboard pages: Deception Traps, Agent Workspace, Incident Timeline, Defense
   Controls, Reports & Audit.
6. Authentication and role-based access control.
