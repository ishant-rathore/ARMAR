---
name: armar-review
description: CodeRabbit-style security, correctness, and maintainability review checklist for ARMAR.
---

# ARMAR Review Checklist

- [ ] No real firewall commands, shell execution, or host mutation anywhere.
- [ ] All approval and rollback endpoints enforce server-side role checks (`approver` or `admin`).
- [ ] Stale `case_version` and duplicate approval/execution attempts fail closed (`409 Conflict`).
- [ ] Sensitive payload keys (`password`, `token`, `secret`, `api_key`, `authorization`) are redacted.
- [ ] `AuditLog` has no edit or delete endpoints.
- [ ] UI clearly labels `REPLAY` / `LIVE LAB` and `SIMULATED ONLY` states.
- [ ] Unknown indicators/data are labeled `unknown`, never presented as confirmed safe/malicious.
- [ ] Backend tests pass and frontend builds with zero TypeScript errors.
