# ARMAR Engineering Workflow & Agent Skills

This repository adopts structured engineering practices inspired by:
- **Superpowers (`obra/superpowers`)**: Spec-first planning, Test-Driven Development (TDD), root-cause debugging, and verification-before-completion.
- **GSD (`gsd-build`)**: Phased, context-bounded execution (`Audit -> Backend Core -> Security/RBAC -> Command Center UI -> Verification`).
- **CodeRabbit (`coderabbitai`)**: Automated review discipline focused on security boundaries, input validation, least privilege, secret redaction, and regression safety.

## Non-Negotiable Safety Rules (PRD §16)
1. **Simulation Boundary (`RESP-02`)**: Never mutate real host firewalls, execute arbitrary shell commands, or send live offensive traffic. Mock containment only.
2. **Human Governance (`RESP-01`)**: High-impact or threshold-exceeding actions require authenticated `approver`/`admin` approval bound to `case_version` and TTL.
3. **Secret Redaction (`DATA-01` / `NFR-008`)**: Redact passwords, tokens, API keys, and sensitive fields before persistence, LLM context, UI rendering, or report export.
4. **Evidence Integrity (`AI-02`)**: Findings must trace to stored `event_id`s or be explicitly marked unknown/hypothesis. Never invent live metrics or telemetry.
5. **Append-Only Audit (`AUD-01`)**: Never expose delete/edit endpoints for `AuditLog`.
6. **Verify Before Done**: Run `pytest -q` (backend) and TypeScript/Next.js production build + live API/UI checks before claiming completion.

## Local Claude Skill Directory
- `.claude/skills/armar-tdd/SKILL.md` — TDD & verification workflow (Superpowers pattern)
- `.claude/skills/armar-gsd/SKILL.md` — Phased execution workflow (GSD pattern)
- `.claude/skills/armar-review/SKILL.md` — Security & code review checklist (CodeRabbit pattern)
