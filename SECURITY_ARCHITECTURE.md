# ARMAR Security Architecture

## Components

| Component | Path | Port | Role |
|---|---|---|---|
| ARMAR backend | `backend/` | 8000 | FastAPI API, LangGraph five-agent pipeline, WebSocket, SQLite, audit log |
| Dashboard | `frontend/` | 3000 | Next.js dashboard; real API + WebSocket data |
| Vulnerability lab | `test-lab/` | 3001 | Deliberately vulnerable target, synthetic data only |
| Decoy service | `deception/` | 8081, 2222 | Isolated honeypot traps, synthetic credentials |

## Data flow

```
Attacker / Red Team request
  -> Vulnerability lab middleware captures real HTTP request
  -> POST /api/events/ingest  (X-Decoy-Key, redaction, event_id dedup)
  -> Incident (grouped by source IP, 15 min window)
  -> Sentinel -> Deception -> Investigator -> Intelligence -> Defense
  -> Gemini analysis (schema-validated, optional, never blocks the pipeline)
  -> WS broadcast /ws/incidents -> dashboard updates live
  -> Human approval gate (approver/admin role required)
  -> Defense sync: approved controls pushed to lab /armar/controls
  -> Lab enforces block (403), rate limit (429), session termination (401)
  -> Incident report (Markdown, includes AI status)
```

## Trust boundaries and controls

- **Network isolation.** Docker Compose puts `test-lab` on `lab_net`, an
  internal-only network. The lab has no outbound internet access. The backend
  joins both `lab_net` and the default network so only it can talk to Gemini.
- **Container hardening.** Lab: read-only root filesystem, tmpfs `/tmp`, DB in
  `/tmp/lab.db`, `cap_drop: ALL`, `no-new-privileges`. Decoy: `no-new-privileges`,
  `cap_drop: ALL`. Backend: `no-new-privileges`.
- **No dangerous sinks in the lab.** No shell execution, no host file reads,
  no disk-stored uploads, no production DB access, synthetic credentials only.
- **Authentication and RBAC.** HMAC-SHA256 signed demo tokens with roles
  `viewer`, `analyst`, `approver`, `admin`. Approvals need `approve`; AI config,
  website delete and rule approval need `admin`.
- **Secrets.** Gemini API key and website integration tokens are encrypted with
  Fernet before storage. The API returns only a masked key. The frontend never
  stores the API key in `localStorage`. `.env` is gitignored.
- **Telemetry hygiene.** Sensitive keys (`password`, `token`, `api_key`, …) are
  redacted before storage, reports and AI context. Every event gets a
  deterministic `event_id`; duplicates are skipped.
- **AI governance.** Gemini output is validated against the `GeminiAnalysis`
  schema. It is advisory only: AI never executes commands, changes policy or
  performs actions. If no key exists or the call fails, the incident stores an
  explicit `unavailable` or `error` status. Prompt-injection guard: telemetry
  is passed as untrusted data.
- **Human-in-the-loop.** High-impact actions (`block_source_ip`,
  `terminate_session`) and anything at/above `APPROVAL_THRESHOLD` (80) require
  an authenticated approver. Actions have a TTL, are lab-scoped, and support
  rollback. No host firewall is modified.
- **Audit.** Append-only `audit_logs` table. No edit or delete endpoint exists.
- **Red Team allowlist.** `/api/detection-lab/run` accepts only
  `localhost:3001` and `127.0.0.1:3001` over `http`. Any other target is
  rejected with HTTP 403.
- **Learning limits.** Feedback and rule proposals are stored for rule-based
  adaptation and historical evaluation. Agents cannot edit code or permissions.
  The UI states that this is not LLM self-training.

## Known limitations

- Demo auth uses fixed synthetic accounts and a local HMAC secret; it is not
  production identity.
- The local indicator list is a sample feed, not a live threat intelligence feed.
- Docker-level isolation was configured in `docker-compose.yml`; verify it on a
  machine with Docker installed.
- SQLite is used instead of PostgreSQL for the hackathon MVP.
