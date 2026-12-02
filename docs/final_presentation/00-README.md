# Final presentation packet — Calderwick / UC4 Help Desk Identity Verification (Pod 13)

Built against `docs/final_presentation_requirements` (Definition of Done & Evidence + Evaluation Matrix). Only the documentation needed to satisfy that checklist is included here; everything else stays in `docs/` as supporting material.

| Area | Done means | Evidence in this packet |
|---|---|---|
| Scope | The one journey runs end to end; everything else is on the not-in-this-version list | [01-scope-not-in-this-version.md](01-scope-not-in-this-version.md) |
| Golden evals | All 20 golden cases run and score meets the pass threshold; smoke set passes | [02-golden-evals-run-log.md](02-golden-evals-run-log.md) |
| Controls | Guardrails on: least privilege, human approval, injection defense, validation, caps | [03-controls-checklist.md](03-controls-checklist.md) |
| Security | OWASP LLM and agentic scorecard complete; no open high-risk gap | [04-owasp-security-scorecard.md](04-owasp-security-scorecard.md) + [09-owasp-scorecard.csv](09-owasp-scorecard.csv) |
| Decisions | K1–K12 recorded and locked by the room | [05-decision-log.md](05-decision-log.md) |
| Version | Tagged at the freeze; no code changes after | [06-version-tag.md](06-version-tag.md) |
| Package: handoff | Who runs it, runbook, limits, value against baseline | [07-handoff.md](07-handoff.md) §1–4 |
| Package: path to production | Hardening backlog with OWASP gaps, sponsor/owner, real-data and access needs, first 30 days | [07-handoff.md](07-handoff.md) §6 |
| Package: readiness | Production readiness checklist, with evidence where available | [07-handoff.md](07-handoff.md) §5 |

## Gap-closing actions performed while assembling this packet (2026-12-02)

1. **Golden evals re-run** (`python run_evals.py --output runtime/spec-v2-evaluations`) to get a current, dated run log rather than citing a stale number — see [02](02-golden-evals-run-log.md).
2. **Backend test suite re-run** (`python -m unittest discover -s tests`) — 445/445 passing, used as current Controls/Security evidence instead of the README's older "90 passing" figure (README is stale and should be refreshed separately).
3. **Dependency pin audit** (manual, offline — no network access in this environment for `pip-audit`/`npm audit`): confirmed every entry in `requirements.txt` and `package.json` uses an exact pinned version (no floating `^`/`~`/unpinned ranges). This closes the verifiable part of the LLM04/ASI04 "no independent dependency audit" gap for the demo's local scope; a networked CVE scan against pinned versions remains a path-to-production item (see [07-handoff.md](07-handoff.md) §6).
4. **Repo tag created**: `presentation-freeze-2026-12-02`, pushed to `origin/main` along with this packet — see [06-version-tag.md](06-version-tag.md).
5. **OWASP scorecard reviewed row-by-row**: no row is an open high-risk gap — every applicable row (17 of 20; 3 are "Not applicable" in current scope) has a working, tested compensating control. Remaining gaps are explicitly scoped to live-provider/production integration, which is out of scope for this local demo and is carried forward as the hardening backlog in [07-handoff.md](07-handoff.md) §6.
6. **Golden eval artifacts bundled into the packet** — `runtime/` (where `run_evals.py` writes by default) is gitignored, so the run's own output never reaches Git on its own. The presentable subset (trace ZIP, score summary, golden-cases plan, data manifest, methodology, policy) is copied into [golden-evals-evidence/](golden-evals-evidence/) so the evidence actually ships with the packet instead of only existing on the machine that ran it.
