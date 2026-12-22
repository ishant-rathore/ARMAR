---
name: armar-tdd
description: Superpowers-style spec, TDD, and verification workflow for ARMAR changes.
---

# ARMAR TDD & Verification Skill

1. Define exact acceptance criteria mapped to PRD requirement IDs (`FR-xxx`, `NFR-xxx`, `AC-xx`).
2. Write or update focused tests in `backend/tests/` before finalizing implementation changes.
3. Keep changes minimal, cohesive, and aligned with existing schemas and routes.
4. Run `backend\.venv\Scripts\python.exe -m pytest -q` and frontend `next build` after edits.
5. Record actual verification results; never claim untested features as verified.
