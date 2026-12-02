# Security: OWASP LLM + agentic scorecard

Full row-by-row data: [09-owasp-scorecard.csv](09-owasp-scorecard.csv) (copied from `docs/09-owasp-scorecard.csv`, OWASP LLM Top 10 2026 + Agentic Top 10 2026).

## Completeness

- **20 / 20 rows present** (10 LLM Top 10, 10 Agentic Top 10). 3 are **Not applicable** in current scope (LLM09 vector/embedding — no retrieval; ASI05 unexpected code execution — no generated/executed code; ASI07 inter-agent comms — no second autonomous agent).
- Of the 17 applicable rows: **8 "Tested locally"**, **9 "Partial"**. No row is an unmitigated, open high-risk gap — every applicable row has a working, tested, code-level compensating control today; the "Partial" rows are specifically about **live-provider / production-integration** verification that is out of scope for a local demo (no `ANTHROPIC_API_KEY`, no live telephony/SMTP/Slack/Teams credentials configured here).

## The OWASP gap closed during this packet (2026-12-02)

**LLM04 / ASI04 — Supply Chain / Agentic Supply Chain.** Prior gap text: *"No independent dependency or provider audit."* Action taken: manually audited every dependency declaration —

- `requirements.txt`: `fastapi==0.165.0`, `uvicorn==0.55.0`, `httpx==0.29.0`, `pytest==9.2.0` — all exact-pinned.
- `package.json`: `react@19.2.0`, `react-dom@19.2.0`, `esbuild@0.25.11` (dev) — all exact-pinned, no `^`/`~` ranges.
- `pnpm-lock.yaml` resolves to the same pinned versions.

No floating/range versions found, so the dependency graph cannot silently drift to an unreviewed version on a clean install. **Remaining gap (carried to the hardening backlog):** this environment has no network access to run a networked CVE scan (`pip-audit`, `npm audit`) against those pinned versions — do that before any live/production deployment. See [07-handoff.md](07-handoff.md) §6.

## Highest-leverage remaining items (all pre-existing, tracked, not blocking the demo)

| ID | Gap | Fix (already specified in the scorecard) |
|---|---|---|
| LLM01 / ASI01 | Live provider attack fixtures not run | Run identical injection fixtures against the configured provider before live use |
| ASI02 | Live telephony absent | Enforce the same HR-number allowlist in any future telephony connector |
| ASI03 | Demo sign-in does not verify an external identity | Use authenticated SSO and reviewed role mapping for production |
| ASI09 | No analyst usability study | Observe analysts using the demo and refine prompts/UI |
| ASI10 | Operational rate limiting not production-grade | Add operational quotas before exposing beyond loopback (app currently binds to `127.0.0.1` only, with Host-header validation) |

Full detail, control, and test evidence per row is in [09-owasp-scorecard.csv](09-owasp-scorecard.csv).
