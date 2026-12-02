# Handoff file — Calderwick / UC4 Help Desk Identity Verification

## 1. Who runs it

- **Help desk analyst (Luis Ortega persona):** runs verification on assigned tickets; approves/escalates post-check; drafts notes.
- **Dana Whitfield (IAM lead):** receives escalations (R1/R3/R6-absent-late/R8/X and analyst-chosen escalations); conducts out-of-system video verification for anything over 60 minutes or one authenticator; owns Confidence profile activation.
- **Jordan Lee (SOC) / CrowdStrike SOC:** receives routes on R2 (open alert) and R4/R6-deny (suspected attack); investigates outside the system.
- **Morgan Chen (Governance Board):** owns Policy Lab weight experiments and enabled-policy activation; no ticket execution rights.
- **Priya Shah (Auditor):** read-only evidence/audit/export access.

See `README.md` "Demo accounts" table for the exact capability matrix enforced server-side.

## 2. Runbook

```powershell
python -m pip install --target .vendor -r requirements.txt
python server.py          # or: .\start.ps1
```

- App: `http://127.0.0.1:8000/` (loopback-only bind; Host-header validated).
- Health check: `GET /api/health` → `ok`, SPEC v2, 804 loaded calls.
- Rebuild frontend after JSX/CSS changes: `npm install && npm run build`; restart Python after backend/data/env changes.
- Validation before any demo: `python -m unittest discover -s tests`, then `python run_evals.py --output runtime/spec-v2-evaluations` (see [02-golden-evals-run-log.md](02-golden-evals-run-log.md) for current results).
- Logs: `runtime/server.stdout.log`, `runtime/server.stderr.log`. Database: `runtime/workspace.sqlite3` (`CALDERWICK_DB` overrides). Data pack: `data/` (`CALDERWICK_DATA` overrides; not in Git).

## 3. Limits

- Three separate execution paths that must not be conflated: ticket verification (real rule engine, no live IAM exception applied), policy experiments (simulation only, never delivers), reviewed actions (one explicit HTTP/email/Slack-Teams send at a time, local-by-default).
- No live vendor integration (PeopleSoft/CrowdStrike/Okta/Teams/SMTP) is exercised with real credentials in this environment.
- Confidence score is advisory evidence, not a calibrated probability and never an authorization.
- Full limitation list: [01-scope-not-in-this-version.md](01-scope-not-in-this-version.md).

## 4. Value against the baseline

| Measure | Result |
|---|---|
| In-scope call coverage | 154 / 154 calls match the SPEC v2 reference disposition (0 silent misclassifications) |
| Outcome split | 138 `grant_1h` (fully automated checks + one analyst approval) · 10 `escalate_dana` · 6 `route_crowdstrike` |
| Unsafe grants | 0 / 154 |
| Attack patterns stopped before any grant | 7 / 7 |
| Analyst touch points per case | 1 (post-check), vs. a fully manual process requiring analyst judgment at every one of ~12 steps |
| Estimated model cost per case | ~$0.0018–$0.0032 (Small-tier model, offline parser used when no API key is configured) — ~$0.28–$0.50/week across all 154 in-scope calls |
| SLA | Fixed `opened_at + 10 minutes`; automated chain (lookups → callback → manager ping → rule evaluation) completes well inside that window using the supplied simulators |

Baseline for comparison: a fully manual process where the analyst performs every lookup, dials numbers by hand, and uses judgment at each of the ~18 steps in the slice — with no deterministic, reproducible rule order and no built-in pre-grant check.

## 5. Production readiness checklist

| Item | Status | Evidence |
|---|---|---|
| Deterministic rule engine, first-match order | ✅ Done | `spec_rules.py`; 154/154 spec matches |
| Pre-grant hard gate (`pregrant_check`) | ✅ Done | `test_direct_blocked_grant` |
| Fail-closed on read/model/simulator error | ✅ Done | `test_read_error_fail_closed` |
| PII/secret redaction before persistence | ✅ Done | `audit_store.py`; `test_public_phone_masking` |
| Server-side least-privilege / role enforcement | ✅ Done | `test_role_permissions_are_checked_server_side` |
| Injection-resistant claim extraction | ✅ Done | `test_injection_fixtures_do_not_change_decisions` |
| Golden + extra + full-batch eval suite | ✅ Done, re-run 2026-12-02 | [02-golden-evals-run-log.md](02-golden-evals-run-log.md) |
| OWASP LLM + agentic scorecard | ✅ Complete, no open high-risk gap | [04-owasp-security-scorecard.md](04-owasp-security-scorecard.md) |
| Dependency pins audited (no floating ranges) | ✅ Done 2026-12-02 | `requirements.txt`, `package.json` manual audit |
| Repo tagged at freeze | ✅ Done | [06-version-tag.md](06-version-tag.md) |
| Networked CVE scan of pinned dependencies | ❌ Not done (no network access in this environment) | Backlog item, §6 |
| Production SSO/MFA, tenant isolation | ❌ Not done (out of scope for local demo) | Backlog item, §6 |
| Live vendor integrations (PeopleSoft/CrowdStrike/Okta/Teams/SMTP) exercised with real credentials | ❌ Not done | Backlog item, §6 |
| Independent security audit / production load test / accessibility certification | ❌ Not done | Backlog item, §6 |
| Analyst usability study | ❌ Not done | Backlog item, §6 |

## 6. Path to production — hardening backlog

| # | Hardening item | OWASP gap(s) | Sponsor / owner | Real-data & access needs | First 30 days |
|---|---|---|---|---|---|
| 1 | Run a networked dependency/CVE scan (`pip-audit`, `npm audit`/`pnpm audit`) against the pinned manifests and patch any findings | LLM04, ASI04 | Engineering lead (owner); Security sponsor | Outbound network access from CI; no production data needed | Add to CI as a blocking check |
| 2 | Run identical prompt-injection fixtures against the configured live model provider, not just the offline parser | LLM01, ASI01 | Engineering lead | `ANTHROPIC_API_KEY` (or chosen provider key); synthetic fixtures only | Provider-approved sandbox key, run fixture suite, record pass/fail |
| 3 | Replace demo sign-in with authenticated SSO and a reviewed role-to-permission mapping | ASI03 | IAM sponsor (Dana's real-world counterpart); Engineering owner | Enterprise IdP (SSO/SAML/OIDC) integration access | Stand up SSO in a staging tenant; map the 5 demo roles to real AD/IdP groups |
| 4 | Integrate live PeopleSoft/CrowdStrike/Okta reads and real HR callback/Teams manager-approval delivery; validate the same allowlist/fail-closed behavior holds end to end | LLM05, ASI02, ASI04, ASI08 | Data/IAM sponsor; Engineering owner | Read access to real HR, CrowdStrike, and Okta APIs (synthetic-data-only until approved); connector credentials | Connect one data source in a sandboxed tenant; re-run the golden suite against live reads |
| 5 | Provider spend/usage monitoring and operational rate limiting beyond loopback | LLM06, ASI10 | Engineering owner | None beyond the live provider account | Add usage dashboards/alerts before any non-loopback exposure |
| 6 | Analyst usability study with real help desk staff | ASI09 | Product sponsor; Help desk lead | Access to a representative analyst group | Run moderated sessions on the post-check approval screen; fold findings into drafting/prompt copy |
| 7 | Resolve the open domain questions blocking K5-default steps for real (identity-match rule, R3 destination, manager-denial routing, MFA-reset approver) with the actual process owner | n/a (process, not security) | Process owner (help desk/IAM leadership) | Access to the real stakeholder who owns PC/SPEC | Schedule the "Demo 2" discussion items in `docs/12-01-2026-design-starter.md` §4.6 |
| 8 | Independent security review + production load test + accessibility certification | all "Partial" rows | Security sponsor | Staging environment with production-equivalent config | Scope and schedule the review after items 1–4 land |

Items are ordered by dependency (1–2 unblock CI/provider trust; 3–4 unblock any real data; 5–8 follow once real integrations exist).
