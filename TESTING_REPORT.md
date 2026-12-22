# ARMAR Testing Report

Date: 2026-12-22 (updated with Gemini analysis pipeline, website heartbeat sync, dashboard module wiring).

## Automated checks

| Check | Command | Result |
|---|---|---|
| Backend test suite | `cd backend && .venv/Scripts/python.exe -m pytest -q` | PASS — 18 passed |
| Frontend production build | `cd frontend && npm run build` | PASS — compiled, TypeScript OK |
| Python syntax of lab and changed modules | `python -m py_compile test-lab/app.py ...` | PASS |
| Live lab + backend run | lab on `127.0.0.1:3001`, backend on temporary DB | PASS — see below |

## What the backend tests cover

- Risk severity bands and deterministic, explainable scoring.
- LangGraph five-agent graph end to end (Sentinel → Deception → Investigator →
  Intelligence → Defense → approval gate) on simulated events.
- Live decoy event ingestion: same source IP joins one incident, risk rises.
- Trap heartbeat registration and trap health statistics.
- Approval flow: stale `case_version` rejected, mock TTL containment records,
  audit entries, rollback, secret redaction, Markdown report.
- RBAC end to end: unauthenticated 401, viewer 403, approver 200, audit
  read-only, quarantine of malformed telemetry.
- Module B/E/F/H: default lab registration, Fernet encryption round-trip,
  Gemini key never returned raw, detection-lab allowlist rejects external
  targets, feedback + rule proposal approval.

## Live end-to-end run (observed)

1. Started the lab on port 3001 and a backend instance on a temporary SQLite DB.
2. `POST /api/websites/site_vuln_lab/verify` returned `status: connected` after a
   real request to the lab `/armar/health` endpoint.
3. `POST /api/detection-lab/run` with `sqli_probe` returned `detection_status: DETECTED`,
   HTTP 200, incident created with risk 16/100 Low, verified from stored evidence.
4. The incident trace contains all five agents plus `Gemini AI Reasoning` with
   `status` and `duration_ms` fields.
5. With no Gemini key, `ai_status` is `unavailable` with the reason
   "No Gemini API key configured. Deterministic rule-based agents were used only."
   The Markdown report has an explicit AI unavailable section.

## Manual verification notes

- Real events come from the lab (`test-lab`, port 3001) and the decoy service
  (port 8081). The dashboard "Simulate Threat" button is clearly labelled as
  replay data.
- Red Team Lab results are only `DETECTED` when the matching event is found in
  stored backend incidents; otherwise the result is `MISSED` or `ERROR`.
- Gemini analysis requires a valid API key (Settings → AI Configuration). Without
  a key the incident stores `ai_status: unavailable` and the report says so.
  A live Gemini inference call (with a real key) was not run here because no key
  was available.

## Not verified here

- Docker Compose network isolation and container hardening (needs Docker on the
  host; configuration is in `docker-compose.yml`).
- A live Gemini API call (no key was available in this environment).
- Browser click-through of the updated dashboard (build was checked; UI was not
  viewed in a browser).
