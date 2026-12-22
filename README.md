<<<<<<< HEAD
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
=======

<div align="center">

# 🛡️ ARMAR

### Advanced Cyber Deception & Active Defense Platform

**DECEIVE. DETECT. DEFEND.**

*An AI-powered, multi-agent cybersecurity platform designed to transform reactive security into proactive cyber defense.*

![Hackathon](https://img.shields.io/badge/HACKOCOLYPSE-3.0-blueviolet?style=for-the-badge)
![Domain](https://img.shields.io/badge/Domain-Agentic%20AI%20%26%20Cybersecurity-red?style=for-the-badge)
![Status](https://img.shields.io/badge/Status-In%20Development-yellow?style=for-the-badge)
![Architecture](https://img.shields.io/badge/Architecture-Multi--Agent-blue?style=for-the-badge)

![Python](https://img.shields.io/badge/Python-3776AB?style=flat-square&logo=python&logoColor=white)
![React](https://img.shields.io/badge/React-20232A?style=flat-square&logo=react&logoColor=61DAFB)
![FastAPI](https://img.shields.io/badge/FastAPI-009688?style=flat-square&logo=fastapi&logoColor=white)
![Docker](https://img.shields.io/badge/Docker-2496ED?style=flat-square&logo=docker&logoColor=white)
![PostgreSQL](https://img.shields.io/badge/PostgreSQL-4169E1?style=flat-square&logo=postgresql&logoColor=white)
![LangGraph](https://img.shields.io/badge/LangGraph-Agentic%20AI-green?style=flat-square)

**Built for HACKOCOLYPSE 3.0 | 72-Hour Hackathon**

[Overview](#-project-overview) •
[Features](#-core-features) •
[Architecture](#-system-architecture) •
[Tech Stack](#-technology-stack) •
[Roadmap](#-future-roadmap)

</div>

---

## 📖 Table of Contents

- [Project Overview](#-project-overview)
- [Problem Statement](#-problem-statement)
- [Proposed Solution](#-proposed-solution)
- [Core Features](#-core-features)
- [System Architecture](#-system-architecture)
- [Multi-Agent Architecture](#-multi-agent-architecture)
- [System Workflow](#-system-workflow)
- [Technology Stack](#-technology-stack)
- [Risk Assessment](#-risk-assessment)
- [Repository Structure](#-repository-structure)
- [Getting Started](#-getting-started)
- [Security and Ethics](#-security-and-ethics)
- [Hackathon MVP](#-hackathon-mvp)
- [Competitive Advantage](#-competitive-advantage)
- [Use Cases](#-use-cases)
- [Development Roadmap](#-development-roadmap)
- [Future Roadmap](#-future-roadmap)
- [Team](#-team)
- [Contributing](#-contributing)
- [Disclaimer](#-disclaimer)

---

## 🌐 Project Overview

**ARMAR (Advanced Cyber Deception & Active Defense Platform)** is an intelligent cybersecurity platform that combines **Cyber Deception Technology, Agentic Artificial Intelligence, and Multi-Agent Orchestration** to detect, investigate, assess, and respond to suspicious cyber activities.

Unlike traditional cybersecurity systems that primarily depend on reactive threat detection, ARMAR introduces a proactive approach by deploying isolated deceptive digital environments that attract unauthorized interactions and collect actionable threat intelligence.

The platform uses five specialized AI agents to coordinate security operations, analyze attacker behavior, calculate incident risk, and recommend defensive actions with human oversight.

### Our Vision

To build an intelligent, adaptive, and autonomous cybersecurity ecosystem capable of transforming traditional security monitoring into proactive, intelligence-driven cyber defense.

> **Core Philosophy:** Make attackers reveal their intentions inside controlled deceptive environments before they reach critical production assets.

---

## 🎯 Problem Statement

Modern cybersecurity infrastructures face several significant challenges:

| Challenge | Description |
| :--- | :--- |
| Reactive Security | Traditional systems often respond after suspicious activity has occurred. |
| Alert Fatigue | Security analysts receive overwhelming volumes of alerts and false positives. |
| Limited Threat Context | Conventional systems provide indicators without sufficient behavioral context. |
| Manual Investigation | Incident investigation requires significant human effort and time. |
| Evolving Cyber Threats | Attack techniques continuously evolve beyond static detection rules. |
| Lack of Cyber Deception | Many organizations lack isolated deceptive environments for collecting threat intelligence. |
| Delayed Incident Response | Manual decision-making can increase the time required for containment. |

ARMAR aims to address these challenges through coordinated AI agents, intelligent deception, automated investigation, and controlled defensive response.

---

## 💡 Proposed Solution

ARMAR operates through three fundamental pillars:

### 🎭 DECEIVE — Intelligent Cyber Deception

- Docker-based honeypots
- Decoy administrative portals
- Simulated servers and services
- Fake database environments
- Isolated interaction monitoring
- Deception-based threat intelligence collection

### 🔍 DETECT — Intelligent Threat Detection

- Real-time network monitoring
- Suspicious activity identification
- Network anomaly detection
- Behavioral pattern analysis
- Automated incident investigation
- Threat intelligence correlation

### 🛡️ DEFEND — Controlled Active Defense

- Intelligent risk assessment
- AI-generated response recommendations
- Authorized IP containment
- Rate limiting
- Human-in-the-loop approval
- Automated incident reporting

---

## ⚡ Core Features

| Feature | Description |
| :--- | :--- |
| 🎭 Cyber Deception | Attracts suspicious interactions using isolated decoy environments. |
| 📡 Threat Detection | Monitors network traffic and identifies potential anomalies. |
| 🤖 Multi-Agent AI | Coordinates five specialized AI agents using LangGraph. |
| 🔎 Incident Investigation | Reconstructs incidents from captured security events. |
| 🧠 Threat Intelligence | Correlates indicators and analyzes behavioral patterns. |
| 📊 Risk Assessment | Assigns configurable risk scores between 0 and 100. |
| 🛡️ Active Defense | Recommends contextual and authorized containment actions. |
| 👤 Human-in-the-Loop | Maintains human oversight for sensitive security decisions. |
| 📈 Live Dashboard | Visualizes security events, risk levels, and agent activities. |
| 📝 Incident Reporting | Generates structured, explainable security incident summaries. |
| 🔐 Audit Trail | Records agent decisions and analyst interventions. |

---

## 🏗️ System Architecture

```mermaid
flowchart TD
    A[Network Traffic and Security Events] --> B[Sentinel Agent]
    B --> C[Deception Agent]

    C <--> D[Isolated Docker Honeypots]
    D --> E[Interaction Logs]
    E --> F[Investigator Agent]

    F --> G[Intelligence Agent]
    G --> H[Risk Assessment Engine]
    H --> I[Defense Agent]

    I --> J{Human Approval Required?}
    J -->|Yes| K[Security Analyst]
    K -->|Approved| L[Authorized Defensive Response]
    K -->|Rejected| M[Record Decision]
    J -->|No| N[Permitted Low Impact Action]

    L --> O[Incident Report and Audit Trail]
    M --> O
    N --> O

    E --> P[(Security Database)]
    H --> P
    O --> P

    P --> Q[FastAPI Backend]
    Q --> R[Real-Time Security Dashboard]
```

### Architecture Layers

| Layer | Responsibility |
| :--- | :--- |
| Presentation Layer | Security dashboard and analyst interaction. |
| API Layer | Backend services and real-time event distribution. |
| Agentic AI Layer | Multi-agent reasoning and orchestration. |
| Detection Layer | Network monitoring and security event collection. |
| Deception Layer | Isolated honeypots and simulated digital assets. |
| Intelligence Layer | Evidence correlation and risk assessment. |
| Defense Layer | Policy-controlled incident response. |
| Data Layer | Incident records, logs, and audit trails. |

---

## 🤖 Multi-Agent Architecture

ARMAR is powered by five specialized AI agents, each responsible for a distinct cybersecurity function.

```mermaid
flowchart TD
    A[01 - SENTINEL AGENT] --> B[02 - DECEPTION AGENT]
    B --> C[03 - INVESTIGATOR AGENT]
    C --> D[04 - INTELLIGENCE AGENT]
    D --> E[05 - DEFENSE AGENT]
    E --> F[Security Analyst and Incident Report]

    style A fill:#1d4ed8,color:#fff
    style B fill:#7c3aed,color:#fff
    style C fill:#0d9488,color:#fff
    style D fill:#d97706,color:#fff
    style E fill:#dc2626,color:#fff
```

### 01. 📡 Sentinel Agent

**Role:** Threat Detection and Network Monitoring

- Monitors network traffic and service activity.
- Identifies suspicious access attempts and anomalies.
- Detects unusual request patterns.
- Generates initial security alerts.
- Initiates the incident investigation workflow.

### 02. 🎭 Deception Agent

**Role:** Intelligent Trap Management

- Manages containerized honeypots.
- Maintains isolated decoy services.
- Collects interaction telemetry.
- Captures suspicious behavioral patterns.
- Protects production environments through isolation.

### 03. 🔍 Investigator Agent

**Role:** Automated Incident Investigation

- Analyzes collected security logs.
- Reconstructs incident timelines.
- Identifies suspicious behavioral patterns.
- Classifies potential attack techniques.
- Generates structured investigation findings.

### 04. 🧠 Intelligence Agent

**Role:** Threat Intelligence and Risk Assessment

- Correlates collected security indicators.
- Evaluates behavioral patterns.
- Determines potential threat severity.
- Calculates incident risk scores.
- Generates actionable intelligence summaries.

### 05. 🛡️ Defense Agent

**Role:** Controlled Incident Response

- Generates defensive recommendations.
- Evaluates applicable security policies.
- Requests human approval for sensitive actions.
- Coordinates authorized containment.
- Generates incident reports and audit records.

---

## 🔄 System Workflow

```mermaid
flowchart LR
    A[Monitor] --> B[Detect]
    B --> C[Deceive]
    C --> D[Investigate]
    D --> E[Correlate]
    E --> F[Respond]
    F --> G[Report]
```

| Step | Operation | Responsible Component |
| :---: | :--- | :--- |
| 01 | Monitor network and service activity | Sentinel Agent |
| 02 | Identify suspicious interactions | Sentinel Agent |
| 03 | Collect telemetry within decoy environments | Deception Agent |
| 04 | Investigate captured security events | Investigator Agent |
| 05 | Correlate evidence and calculate risk | Intelligence Agent |
| 06 | Recommend and authorize defensive actions | Defense Agent |
| 07 | Generate incident report and audit trail | Defense Agent |

---

## 🛠️ Technology Stack

### Frontend

| Technology | Purpose |
| :--- | :--- |
| React.js | Interactive user interface |
| Tailwind CSS | Responsive dashboard styling |
| Chart.js | Security analytics and visualization |
| WebSocket | Real-time security event updates |

### Backend

| Technology | Purpose |
| :--- | :--- |
| Python | Core application and security processing |
| FastAPI | Backend REST API and WebSocket services |
| Scapy | Network packet monitoring and analysis |

### Artificial Intelligence

| Technology | Purpose |
| :--- | :--- |
| LangGraph | Multi-agent workflow orchestration |
| Large Language Models | Contextual reasoning and log analysis |
| Agentic AI | Coordinated investigation and response |

### Database and Infrastructure

| Technology | Purpose |
| :--- | :--- |
| PostgreSQL | Structured incident and security data storage |
| SQLite | Lightweight prototype database alternative |
| Docker | Containerization and isolated honeypots |
| Git | Version control |
| GitHub | Source code collaboration |

---

## 🚨 Risk Assessment

ARMAR uses a configurable **0–100 risk scoring framework** to prioritize security incidents.

| Risk Score | Severity | Recommended Response |
| :---: | :--- | :--- |
| 0–29 | 🟢 LOW | Log activity and continue monitoring. |
| 30–59 | 🟡 MEDIUM | Increase monitoring and notify analysts. |
| 60–79 | 🟠 HIGH | Recommend containment and urgent investigation. |
| 80–100 | 🔴 CRITICAL | Generate priority alert and request immediate analyst approval. |

### Risk Assessment Factors

- Suspicious activity frequency
- Attack technique severity
- Behavioral patterns
- Threat intelligence indicators
- Target asset criticality
- Incident context

Risk scores support analyst decision-making and are not intended to replace verified security evidence.

---

## 📊 Security Operations Dashboard

The proposed ARMAR dashboard provides a centralized interface for monitoring security operations.

### Dashboard Modules

- Real-time threat monitoring
- Security incident feed
- Active honeypot status
- AI agent activity monitoring
- Threat severity distribution
- Incident timeline visualization
- Risk assessment overview
- Response approval panel
- Incident reports
- Security audit logs

---

## 📁 Repository Structure

The following represents the proposed modular repository organization:

```text
ARMAR/
│
├── frontend/
│   ├── public/
│   ├── src/
│   │   ├── components/
│   │   ├── pages/
│   │   ├── services/
│   │   └── assets/
│   └── package.json
│
├── backend/
│   ├── app/
│   │   ├── api/
│   │   ├── models/
│   │   ├── services/
│   │   ├── database/
│   │   └── main.py
│   └── requirements.txt
│
├── agents/
│   ├── sentinel_agent.py
│   ├── deception_agent.py
│   ├── investigator_agent.py
│   ├── intelligence_agent.py
│   ├── defense_agent.py
│   └── orchestrator.py
│
├── honeypots/
│   ├── web_honeypot/
│   ├── ssh_honeypot/
│   └── configurations/
│
├── detection/
│   ├── network_monitor.py
│   └── event_processor.py
│
├── intelligence/
│   ├── correlation.py
│   └── risk_engine.py
│
├── defense/
│   ├── response_engine.py
│   └── approval_manager.py
│
├── database/
├── tests/
├── docs/
│   ├── architecture/
│   └── diagrams/
│
├── docker-compose.yml
├── .env.example
├── .gitignore
└── README.md
```

---

## 🚀 Getting Started

> ARMAR is currently under development. The following setup represents the intended development workflow and may change as implementation progresses.

### Prerequisites

Ensure that the following tools are installed:

- Python 3.11+
- Node.js
- npm
- Docker
- Docker Compose
- Git
- PostgreSQL or SQLite
- Supported LLM API credentials, if required

### 1. Clone the Repository

```bash
git clone https://github.com/YOUR-USERNAME/ARMAR.git
cd ARMAR
```

### 2. Configure Environment Variables

Once the environment template is available:

```bash
cp .env.example .env
```

Configure the necessary database settings and AI provider credentials.

```env
APP_NAME=ARMAR
APP_ENV=development
DATABASE_URL=your_database_connection
LLM_API_KEY=your_api_key
```

Never commit actual API keys or production credentials to GitHub.

### 3. Backend Setup

Once the backend structure is implemented:

```bash
cd backend

python -m venv venv
```

Activate the virtual environment.

**Windows:**

```bash
venv\Scripts\activate
```

**Linux / macOS:**

```bash
source venv/bin/activate
```

Install dependencies and start the intended API entry point:

```bash
pip install -r requirements.txt

uvicorn app.main:app --reload
```

Expected local API URL:

```text
http://localhost:8000
```

Expected API documentation:

```text
http://localhost:8000/docs
```

### 4. Frontend Setup

Once the frontend application is available:

```bash
cd frontend

npm install

npm run dev
```

### 5. Docker Deployment

Once the Docker Compose configuration is implemented and reviewed for network isolation:
>>>>>>> 144fc2ca3a9d225e224cc48a2b1a6a1762887242

```bash
docker compose up --build
```

<<<<<<< HEAD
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
=======
Stop containers:

```bash
docker compose down
```

> Run deception services only inside an isolated and authorized testing environment.

---

## 🔐 Security and Ethics

ARMAR follows a strictly defensive cybersecurity philosophy.

### Security Principles

- **Network Isolation:** Honeypots operate within restricted environments.
- **Synthetic Data:** Decoys must not contain genuine production credentials or sensitive user information.
- **Human Oversight:** High-impact defensive actions require explicit authorization.
- **Least Privilege:** Agents receive only necessary operational permissions.
- **Auditability:** Security decisions and analyst interventions are recorded.
- **Explainability:** AI-generated recommendations include supporting context.
- **Non-Retaliation:** The platform does not conduct retaliatory attacks against external systems.
- **Authorized Testing:** Demonstrations are restricted to environments where explicit permission has been granted.

ARMAR is designed to defend, investigate, and contain threats responsibly.

---

## 🏆 Hackathon MVP

### HACKOCOLYPSE 3.0

**Domain:** Agentic AI in Cybersecurity & System Defense

**Development Duration:** 72 Hours

### MVP Deliverables

- [ ] Live security operations dashboard
- [ ] Docker-based honeypot environment
- [ ] Network and security event monitoring
- [ ] Sentinel Agent
- [ ] Deception Agent
- [ ] Investigator Agent
- [ ] Intelligence Agent
- [ ] Defense Agent
- [ ] LangGraph multi-agent orchestration
- [ ] Risk assessment engine
- [ ] Human-in-the-loop approval workflow
- [ ] Automated incident report generation
- [ ] Integrated end-to-end demonstration

### Demonstration Scenario

1. Initialize the security operations dashboard.
2. Start an isolated decoy administrative portal.
3. Generate authorized simulated suspicious activity.
4. Display the detected security event.
5. Collect decoy interaction telemetry.
6. Execute the multi-agent investigation workflow.
7. Calculate an illustrative incident risk score.
8. Generate a defensive recommendation.
9. Demonstrate analyst approval.
10. Generate the final incident report.

---

## 🥇 Competitive Advantage

| Capability | Traditional Security Approach | ARMAR Proposed Approach |
| :--- | :--- | :--- |
| Security Strategy | Primarily reactive | Proactive deception |
| Threat Detection | Rules and signatures | Behavioral analysis and AI reasoning |
| Investigation | Manual correlation | Multi-agent investigation |
| Threat Context | Individual security indicators | Contextual incident intelligence |
| Risk Prioritization | Static severity rules | Context-aware risk assessment |
| Incident Response | Manual or predefined | AI-assisted and human-governed |
| Explainability | Tool-dependent | Structured AI-generated findings |
| Deception Infrastructure | Often separate | Integrated honeypot management |

ARMAR is designed to complement existing cybersecurity infrastructure rather than replace established security controls.

---

## 🌍 Use Cases

### Enterprise Cybersecurity

Assist security teams in monitoring suspicious activity and investigating potential incidents.

### Security Operations Centers (SOCs)

Support alert prioritization, incident investigation, and coordinated defensive response.

### Small and Medium Businesses

Provide an accessible approach to deception-based threat monitoring.

### Cybersecurity Research

Study suspicious behavioral patterns within isolated and authorized environments.

### Educational Institutions

Demonstrate cybersecurity concepts, multi-agent AI, and defensive security operations.

### Security Training Laboratories

Provide controlled environments for security monitoring and incident response exercises.

---

## ⏳ Development Roadmap

### Phase 1 — Foundation | Hours 0–24

- System architecture and project planning
- Repository initialization
- Backend API foundation
- Frontend dashboard foundation
- Database configuration
- Isolated honeypot environment

### Phase 2 — Intelligence | Hours 24–48

- Security event monitoring
- Five-agent implementation
- LangGraph orchestration
- Incident investigation pipeline
- Threat intelligence correlation
- Risk assessment engine

### Phase 3 — Integration | Hours 48–72

- Frontend and backend integration
- Human approval workflow
- Defensive response demonstration
- Incident report generation
- Testing and validation
- Final hackathon presentation

---

## 🔮 Future Roadmap

```mermaid
flowchart LR
    A[V1.0 Hackathon MVP] --> B[V2.0 Intelligent Defense]
    B --> C[V3.0 Enterprise Security]
    C --> D[V4.0 Autonomous SOC]
```

### V1.0 — Hackathon MVP

- Five-agent architecture
- Containerized honeypots
- Network monitoring
- Real-time dashboard
- Human-approved incident response

### V2.0 — Intelligent Defense

- Machine learning-based anomaly detection
- Adaptive honeypot environments
- External threat intelligence integrations
- Advanced behavioral analytics

### V3.0 — Enterprise Security

- Distributed deception infrastructure
- Multi-tenant architecture
- SIEM and EDR integrations
- Role-based access control
- Enterprise security analytics

### V4.0 — Autonomous SOC Ecosystem

- Policy-governed autonomous defense
- Predictive threat analytics
- Self-healing deception infrastructure
- Advanced incident response orchestration

---

## 👥 Team

**Team ARMAR — HACKOCOLYPSE 3.0**

| Team Member | Role | GitHub |
| :--- | :--- | :--- |
| Member 1 | Project Lead & System Architecture | [Profile](https://github.com/) |
| Member 2 | Agentic AI & Multi-Agent Development | [Profile](https://github.com/) |
| Member 3 | Backend & Cybersecurity Engineering | [Profile](https://github.com/) |
| Member 4 | Frontend & Dashboard Development | [Profile](https://github.com/) |

---

## 🤝 Contributing

Contributions, suggestions, and constructive feedback are welcome, subject to repository permissions.

1. Fork the repository.
2. Create a feature branch.

```bash
git checkout -b feature/your-feature
```

3. Commit your changes.

```bash
git commit -m "Add new feature"
```

4. Push your branch.

```bash
git push origin feature/your-feature
```

5. Open a Pull Request.

Please ensure that contributions follow the project's defensive security principles and ethical guidelines.

---

## 📄 License

The project license will be finalized by the ARMAR development team.

---

## ⚠️ Disclaimer

ARMAR is developed for cybersecurity research, defensive security, educational purposes, and authorized security testing.

The platform must not be used for unauthorized access, malicious activities, offensive operations, or retaliatory cyberattacks.

All demonstrations must be conducted in controlled environments with appropriate authorization.

ARMAR is a hackathon prototype and is not currently intended for production deployment without comprehensive security testing and validation.

---

## 🙏 Acknowledgements

- HACKOCOLYPSE 3.0 Organizing Committee
- Open-source cybersecurity community
- LangGraph and agentic AI ecosystem
- Python and FastAPI communities
- Docker ecosystem
- Cybersecurity researchers and security professionals

---

<div align="center">

## 🛡️ ARMAR

### DECEIVE • DETECT • DEFEND

**From Passive Monitoring to Intelligent Active Defense.**

*Building the next generation of AI-powered cybersecurity.*

Made with innovation, collaboration, and a defensive mindset.

**HACKOCOLYPSE 3.0**

⭐ Star this repository if you find the project interesting!

</div>
>>>>>>> 144fc2ca3a9d225e224cc48a2b1a6a1762887242
