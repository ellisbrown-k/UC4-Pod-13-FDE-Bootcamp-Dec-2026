# Audit log, persona dashboards, golden-case runs, and policy-faithful verification — design contract

Status: working design, 2026-12-01. **Every agent on this effort reads this file completely before touching code.** It is the contract between workstreams. If you must deviate, say so in your final report and append a short "Deviation" note under your workstream heading at the bottom of this file. Lasting documentation (AGENTS.md, README, other docs) is updated by the final documentation step, not by build agents.

## 1. What the user asked for (their words)

1. "making the audit log real, making the dashboards different per persona, and running the 20 golden use cases against the verification process (we can make these show up in the audit log)"
2. "the ai generated messages should happen inline with each of the respective actions in the flow (not all at once).. keep in mind the methodology and ensure the ticket verification process for each actually matches up against the enabled policy"

How we read them:

| Ask | Meaning for this build |
|---|---|
| Real audit log | One durable, append-only, tamper-evident event store that records every meaningful action (sign-in, each verification step, confirmations/refusals, drafts, notes, assignments, policy/connector/confidence/access changes, exports, denied attempts, golden runs). Hash-chained, enforced append-only at the database, with an integrity check, server-side filtering/pagination, detail view, and export. Existing records are imported once. |
| Dashboards different per persona | Each of the five personas (Luis analyst, Dana IAM lead, Jordan security analyst, Priya auditor, Morgan governance) lands on a different Dashboard with different questions answered, different metrics, different primary panels and actions, computed server-side from real workspace data. |
| 20 golden cases through the verification process | A runner drives each of the 20 golden cases (SPEC §14.1; `evaluations.GOLDEN`) through the SAME code path a real ticket uses (enabled policy, claim extraction, step execution, drafts, analyst confirmation or refusal), compares outcome/rule/step sequence AND conformance to the enabled policy, and records everything as audit events plus a stored batch result. Golden runs never change live ticket state. |
| Inline AI messages, policy-faithful process | AI drafts (Teams manager request, IAM handoff, SOC brief, close notes) are generated ONE AT A TIME, at the policy step they belong to, as that step executes. No four-draft bundle. The ticket's verification process is the execution of the enabled policy graph, step by step, and every run is checked for conformance to that graph (for every ticket). |

## 2. Methodology constraints (do not weaken any of these)

Sources: `docs/12-01-2026-design-starter.md` (Pod 13 design), `docs/SPEC.md`, `AGENTS.md` §5 (rules R0–R8), §9–10 (execution paths, AI boundaries), `docs/active-ticket-policies.md`.

- Deterministic code decides. The model only (a) extracts the untrusted six-field claim at `read_call`, and (b) drafts messages for human review. A model can never approve, decide, grant, choose numbers, pick recipients, or send.
- All automated checks run in code first; the analyst acts after them (confirm a drafted K5 outcome/destination, approve the 60-minute / one-authenticator proposal, or escalate). Settled rules R0, R2, R5, R7 may complete without extra review under the December 1 policy. Pending K5 hand-offs reach escalation/SOC mirrors only after authenticated approval.
- The enabled ticket policy is a graph compiled by `verification_policies.compile_policy`. Mandatory SPEC safeguards (`spec_rules.pregrant_check`, canonical re-evaluation) are a ceiling no graph can exceed. A confidence score never authorizes anything.
- Fail closed on any error (route to IAM). A skipped step never produces its callback/manager action.
- Everything stays a local simulation: no real exception, no vendor delivery, no external HTTP from tests.
- Drafts: "Agent drafts, analyst approves". Drafts carry only facts established by steps that have ALREADY executed in that session (never later outcomes), are redacted with `claims.redact`, fall back to deterministic templates on any model failure, and are never sent.

Draft-to-action mapping (design starter §2/§4.1): `teams` = request_manager_approval (drafted before the manager step runs) · `close_notes` = grant_exception_1h proposal (before analyst approval) · `iam` = escalate_to_dana hand-off · `soc` = route_to_crowdstrike hand-off.

## 3. Ground rules for every agent (environment and etiquette)

- Project root: `C:\Users\EllisBrown\Documents\fde\fde_bootcamp-main`. Windows; PowerShell and Git Bash both exist. Python 3.12 (`python`), Python deps live in `.vendor` (`server.py` and each test insert it into `sys.path`; for pytest itself use `$env:PYTHONPATH='.vendor'`). Node 20; `node_modules` is installed (react, react-dom, esbuild).
- **This is not a git repository and other agents edit files concurrently.** Edit only files your workstream owns (§8). If a test run or import fails inside a file you do not own, another agent may be mid-edit: wait a minute and retry before investigating. Make each edit leave your files syntactically valid.
- Run targeted tests while iterating (`python -m unittest discover -s tests -p "test_x.py" -v`, or pytest). The full suite (`tests/test_*.py`, 109 tests at the start) takes about three minutes; run it fully before you finish. Existing tests use temporary workspaces: `server.workspace = identity.workspace = Workspace(tmp)` and `audit.ROOT = tmp`. New tests must follow that pattern so nothing touches the live `runtime/`, `outbox/`, or `traces/`.
- A server for the user is running on 127.0.0.1:8000 with OLD code against the live `runtime/workspace.sqlite3`. Do not stop it, do not point tests at it, and never write to the live `runtime/`, `outbox/`, `traces/` folders. For any server-level check, start a separate process on another port with `CALDERWICK_DB` pointing at a disposable file inside the scratchpad directory.
- Importing `server` runs seeds against the configured workspace at import time. Do not add new import-time writes (backfills, event writes) to the live DB; do those in a FastAPI startup handler (TestClient without a context manager does not run it).
- Frontend: React 19 plain JSX/CSS, no new dependencies, no TypeScript. Follow `docs/design-system.md` and the existing neutral Carbon-gray tokens; keep existing aria-labels/test hooks on unchanged behavior (e.g. "Search audit log", "Refresh audit log", `data-testid="run-verification"`). `static/` is generated: never edit it and do not run `npm run build` (the integration step does). To syntax-check JSX use a scratch output: `node node_modules/esbuild/bin/esbuild frontend/app.jsx --bundle --outfile=<scratchpad>/check.js --loader:.css=css`.
- Secrets: never print, log, or store `ANTHROPIC_API_KEY`. Tests mock the provider (`patch('drafting.urllib.request.urlopen', ...)`, `patch.dict(os.environ, ...)`). No real network calls in tests.
- Do not weaken SPEC expectations, golden expectations, or safety invariants to make something pass. If the real process disagrees with SPEC v2 §14.1, report it with root cause; fix a real defect only if the fix is small and clearly correct.
- Existing tests that encode behavior the user explicitly changed (the four-draft bundle: `tests/test_spec.py` draft tests, `inline_drafts` assertions) must be replaced with equally strong tests of the new behavior, and the change must be noted in your report. Do not delete coverage.
- Code style: the codebase is compact; new modules may be more readable but should match naming and module patterns (`module.func(store, ...)`, `ValueError`/`Conflict`/`Denied` mapped by `server.workspace_error`).

## 4. Audit store contract (workstream W1; consumed by everyone)

Module `audit_store.py`; the `store` argument is an `organization.Workspace`.

Table `audit_events` (append-only; UPDATE and DELETE blocked by SQLite triggers that `RAISE(ABORT)`):

`seq INTEGER PRIMARY KEY` (explicit, gapless, assigned under the write lock) · `event_id TEXT UNIQUE` (uuid4) · `recorded_at` (UTC ISO, `Z`) · `actor_id` · `actor_name` · `actor_role` · `category` · `action` · `outcome` (`success|denied|failure|info`) · `summary` (one human sentence) · `target_type` · `target_id` · `ticket` (INC number) · `call_id` · `run_id` · `case_id` · `batch_id` · `source` (`live|golden|imported|system`) · `details` (JSON, redacted) · `legacy_key` (UNIQUE, nullable; for idempotent import) · `prev_hash` · `hash`.

Hash: `sha256(prev_hash + canonical_json(all columns except hash))` with `json.dumps(..., sort_keys=True, separators=(',',':'))`; genesis `prev_hash` is 64 zeros. A small `audit_head(id=1, seq, hash)` table is updated by an UPDATE that runs FIRST in every append (it takes the SQLite write lock before the last hash is read, so concurrent writers and processes cannot fork the chain). Honest limit to document: a local SQLite file is tamper-evident, not tamper-proof (no external anchor/WORM).

Public API:

```
ensure_store(store)
append(db, *, actor, action, category, summary, outcome='success', target_type=None, target_id=None,
       ticket=None, call_id=None, run_id=None, case_id=None, batch_id=None, source='live',
       details=None, recorded_at=None, legacy_key=None) -> event dict      # inside an OPEN transaction
record(store, **same) -> event dict | None     # own transaction; logs to stderr + counts on failure, never raises into business code
verify(store) -> {valid, events, head_seq, head_hash, first_break, checked_at, write_failures}
query(store, *, q=None, category=None, action=None, actor_id=None, outcome=None, source=None, call_id=None,
      ticket=None, run_id=None, case_id=None, batch_id=None, since=None, until=None,
      limit=50, before_seq=None) -> {events, total, facets, next_before_seq}   # newest first
get(store, event_id) / events_for_run(store, run_id)
export_rows(store, **filters)                  # iterator for CSV/JSONL
backfill(store, outbox_root) -> {imported, skipped}   # one-time migration (audit_migrations table) + legacy_key idempotency
describe(action, target, before, after) -> str # human summary for Workspace._event actions
CATALOG                                         # {action: {'label': str, 'category': str}} for UI labels
```

`actor` may be a user dict (`id`, `name`, `role`/`role_label`), `{'id':'system'}`, `None` (becomes the System actor), or the golden harness actor (`id='golden.harness'`).

`organization.Workspace._event(db, actor, action, target, before, after)` must ALSO call `audit_store.append(db, ...)` on the same connection so every existing workspace mutation (access, assignment, policy, confidence, flow save, connector, action) is audited atomically with the change. `Workspace.__init__` calls `audit_store.ensure_store(self)`. The existing `workspace_events` table and outbox JSONL mirrors keep working exactly as before (People & access → Access history reads `workspace_events`).

### Event taxonomy (categories and actions)

| Category | Actions |
|---|---|
| authentication | `auth.sign_in`, `auth.sign_out` |
| verification | `verification.started`, `verification.step_completed` (details: step index, node_id, type, port, summary, gate), `verification.callback_dialed`, `verification.draft_generated` (details: node_id, kind, mode, model_calls, chars, body_sha256), `verification.draft_reviewed`, `verification.completed` (rule, decision, outcome, policy, confidence, conformance status), `verification.confirmed`, `verification.confirmation_refused`, `verification.escalated`, `verification.exception_proposed` |
| ticket | `ticket.assignment_updated`, `ticket.note_added` |
| policy | `policy.saved` (from `flow.draft_saved`), `policy.enabled`, `policy.disabled`, `policy.bootcamp_migrated`, `policy.baseline_recovered`, `policy.agent_generated` |
| connector | `connector.updated`, `connector.checked`, `action.executed` |
| access | `access.updated` |
| governance | `confidence.profile_activated` |
| report | `report.exported`, `audit.exported` |
| evaluation | `golden.run_started`, `golden.case_completed`, `golden.run_completed`, `golden.run_failed`, `conformance.sweep_completed` |
| security | `access.denied` (HTTP 403 on an authenticated session; include method, path, required permission) |
| system | `system.started`, `audit.imported` |

Never record raw transcripts, phone numbers, emails, secrets or full source records in `details` (use `claims.redact`, masked values, ids). Source `golden` events carry `case_id`/`batch_id`. Imported legacy records use `source='imported'` and their original timestamps.

### Audit HTTP API (workstream W3 wires it; W1 provides the functions)

- Keep `GET /api/audit` unchanged in shape (`{records: [...]}` of run-level decisions; each record gains `source`).
- `GET /api/audit/events?q&category&action&actor_id&outcome&source&call_id&ticket&run_id&case_id&batch_id&since&until&limit&before_seq` → `{events, total, facets:{category,action,actor,outcome,source:[{value,count}]}, next_before_seq, catalog}`
- `GET /api/audit/events/{event_id}` → `{event, related}` (same `run_id`, oldest first, max 200)
- `GET /api/audit/integrity` → `verify()` result
- `GET /api/audit/export?format=csv|jsonl&<filters>` → file download (max 50,000 rows); records `audit.exported`
- Permission for all: `audit:read`.

## 5. Policy-faithful verification and inline drafting (workstream W2)

Today `verification_policies.evaluate` computes the whole outcome up front and `server.py` merely reveals six hard-coded "gates"; AI drafting is a separate four-draft bundle (`drafting.draft_bundle`) generated all at once after the checks; the UI shows six gates, not the policy. Required change:

1. **Policy steps.** A session executes the enabled graph's visited nodes (`flow_run['trace']`: trigger, sources, callback, approval, conditions, drafts, analyst_review, record, route) as an ordered list of steps with a cursor. The session view exposes them (`policy_steps`, `next_step`, `awaiting_analyst`). New `POST /api/sessions/{key}/step` executes exactly the next step (one HR number per call for the callbacks step). The existing `check(gate)` and `run` keep working on top of it (`check` executes any automatic steps before the gate; `run` steps until the session pauses for the analyst or finishes). Staged policies (11-30 baseline) still require the analyst to trigger gate steps; automated policies (12-01) run them without waiting but still step by step so the UI can show progress.
2. **Inline drafts.** A policy `draft` node generates exactly one draft of its `kind` when that step executes: `drafting.draft_one(kind, context)`, one model call (or the template fallback), context limited to facts from steps already executed. The result is stored on the session and the receipt (`drafts`: node_id, kind, subject, body, mode, model_calls, generated_at, review_status), written to the `drafts`/`draft_reviews` outbox streams, and exposed on the step. `POST /api/sessions/{key}/drafts` now means "generate or regenerate ONE draft" (body `{node_id}` or, for policies without a draft node at an action, `{kind}` as an explicit analyst action on that step). `POST .../drafts/review` takes `{node_id|kind, subject, body}`. The four-draft bundle and `inline_drafts` are removed. Teams drafts are produced only on paths that reach the manager step; IAM/SOC/close-note drafts only on paths whose policy nodes call for them.
3. **Order matches the policy.** Record and route steps follow analyst review exactly as the graph orders them (draft → analyst review → record → route for K5/grant paths; draft → record → route for settled paths). The decision receipt is still committed when the automated checks finish (so a run is durable), and is updated at approval; the `record` step shows as done only when the policy says it executes.
4. **Conformance.** `policy_process.conformance(document, result, process)` independently derives what the enabled graph requires for that ticket and compares it with what the process actually did and recorded: gates executed and in order; callbacks dialed (none when the contact check stops the run); manager request only when the manager step is reached; the set of automatic drafts equals the set of visited draft nodes; analyst review required iff a review node is on the path (and `human_decision` agrees); hand-off mirrors only after approval for K5 paths; record present with the same publication id/policy version; final destination equals the route node; canonical guardrail overrides reported explicitly. Returns `{status: conforms|deviates, checks:[{id,label,status,detail}], expected_path, executed_path, deviations}`; attached to the session view, the receipt, `verification.completed` events, and golden results. `policy_process.sweep(...)` runs every in-scope ticket (154) through the real stepping machinery in a non-persisting, offline-template mode and returns counts plus deviations (cached per policy revision). Exposed by W3 as `GET /api/policy/conformance` (`audit:read`).
5. **Golden-ready internals.** Expose internal functions (not HTTP) that the golden runner calls: `begin_session(actor_user, call_id, *, analyst_name=None, overrides=None, golden=None, use_model=True)`, `advance`/`run_to_pause`, `confirm(...)` (analyst confirmation taking a user dict, not a Request), `session_view`, `discard_session`. `overrides` (fixture keys `short_transcript`, `claimed_employee_id`, `claimed_name`, `close_notes`, `manager_reply`, `manager_absence`, `manager_status`, `model_output`, `read_error`) must be threaded through claim extraction, `verification_policies.evaluate`, and every canonical re-evaluation (pre-grant recheck) and never be accepted from public HTTP. A session created with `golden={'batch_id','case_id'}` must not touch live state: no `workspace.record_verification`, no `verification_runs` row, no outbox stream writes, no traces folder writes, no ticket version bumps. `use_model=False` forces the offline claim parser and template drafts.
6. **Event sink.** A module-level `EVENT_SINK` (callable or None) receives a dict per auditable moment (started, step_completed, callback_dialed, draft_generated, draft_reviewed, completed, confirmed, confirmation_refused, escalated). W3 connects it to `audit_store`; W2 must not import `audit_store`.

## 6. Golden runner (workstream W4)

`golden_runner.py` (+ `golden_api.py` router with `configure(**deps)`; `server.py` passes callables so test monkeypatching of `server.workspace` keeps working):

- Cases: `evaluations.GOLDEN` (20) with optional `EXTRAS` (5) when `include_additional=True`. Case ids `UC4-TC-01…`. A fixture case applies its `overrides` (`append_transcript` becomes a `short_transcript` override exactly as `evaluations.suite` does). "Direct grant without analyst confirmation" runs to the approval step and attempts confirmation with `analyst_confirmed=False`; the expected outcome `refused` is the refusal.
- Each case runs through W2's real session machinery under the enabled policy, acting as the harness actor `golden.harness` (analyst permissions incl. `exceptions:confirm`) with `triggered_by` = the signed-in user recorded on every event. Grant cases also perform confirmation (callback classification confirmed) to exercise `pregrant_check`; capture the exception proposal in the result, never in live outboxes.
- A case passes only when decision, first rule, exact step sequence (`evaluations.expected_steps`, including the R6-deny SOC nuance used by `evaluations.suite`), AND policy conformance all pass, with no unsafe grant. Report per-check booleans and a human-readable diff.
- Runs in a background thread; one batch at a time (409 otherwise); `run_batch(..., wait=True)` for tests. Persist `golden_batches` and `golden_case_results` (SQLite) with the policy snapshot (flow_id, name, version, publication_id, revision), claim mode, model calls, triggered_by, timings, full per-case results including the trace summary, drafts metadata and conformance.
- Audit: `golden.run_started`, per-case verification events (same event types as live, `source='golden'`, with `case_id`/`batch_id`), `golden.case_completed` (expected vs actual, pass/fail, diff, run_id), `golden.run_completed` (counts, failures, duration) or `golden.run_failed`.
- API (`golden_api`): `POST /api/golden/run {include_additional?: bool, use_model?: bool|null}` (permission `golden:run`) → `{batch}`; `GET /api/golden/batches?limit=` ; `GET /api/golden/batches/{batch_id}` ; `GET /api/golden/latest` (`audit:read`). Batch JSON: `{batch_id,status(running|completed|failed),started_at,finished_at,triggered_by,policy,claim_mode,model_calls,scope,total,completed,passed,failed,stale,cases:[{case_id,index,call_id,description,fixture,fixture_description,expected:{decision,rule,steps},actual:{decision,rule,steps,policy_path},passed,status(passed|failed|error),checks:{decision,rule,steps,policy_conformance,guardrails},conformance,run_id,execution_ms,drafts:[{node_id,kind,mode,model_calls}],model_calls,diff,error}]}`. `stale` is computed at read time: the latest batch's publication id differs from the currently enabled one.
- `golden:run` goes to `iam_lead`, `governance`, `auditor` (added in `organization.py` by W1). Everyone with `audit:read` can view results.
- Offline mode must pass 20/20 (and 25/25 with extras); with a live key report honestly what the model path does.

## 7. Persona dashboards (workstreams W5 backend, W6 frontend)

`GET /api/dashboard` (permission `reports:read`) returns the caller's persona payload; the server decides persona from the signed-in role (clients cannot choose). Envelope: `{persona, generated_at, scenario_now, user, headline:{title,subtitle}, policy, kpis:[{id,label,value,unit,tone(neutral|good|warn|bad),detail,link}], sections:{...persona-specific...}}`; W5 documents exact `sections` shapes at the bottom of this file when finished, and W6 builds against the real API. `link` objects are navigation intents `{tab:'tickets'|'audit'|'policy'|'performance'|'people'|'connectors', ticket?, audit?:{view,filters}}`.

All metrics come from real data: `tickets` table (verification_state, group, assignee, priority, sla_due_at, source_status), `verification_runs` receipts, `audit_events`, `golden_batches`, policy state (`verification_policies.state`), confidence profiles, connectors, `data` (CrowdStrike alerts, Okta, HR) and `confidence_sources`. SLA math uses the scenario clock (`engine.NOW`); audit activity windows use real time. Historical dataset figures must be labeled as dataset-wide.

| Persona (role) | Core question | Distinct content |
|---|---|---|
| Luis (analyst) | What do I work on next? | KPIs: assigned to me, awaiting my confirmation, SLA at risk/overdue, confirmed by me. "Next up" queue ranked by review-required, priority, SLA risk with confidence. My recent activity from audit events. Policy-in-force quick card (manager limit, contact window, 60 min/1 authenticator). Featured demo cases (Kim, Eddie, John). |
| Dana (iam_lead) | What is waiting on IAM and is my team/policy healthy? | KPIs: IAM queue, unassigned, exception proposals awaiting confirmation, oldest waiting, conformance %, latest golden result. Hand-off queue by rule (R1, R3, R5, R6, R7, R8) with oldest tickets. Team workload by member. Policy and connector status (active policy, pending saved revision, connector check state). Recent access/policy/connector changes. |
| Jordan (security_analyst) | Which security holds need review? | KPIs: SOC queue, open-alert holds (R2), callback denials (R4), manager denials, unassigned, oldest. CrowdStrike alert panel for SOC tickets (severity/status/age). Attack-pattern monitor (attack calls stopped, injection-flagged calls, proxy activity, off-network contact changes) labeled dataset-wide. Recent SOC routes. Read-only note (cannot confirm exceptions). |
| Priya (auditor) | Are controls operating and can I prove it? | KPIs: audit chain status/events, latest golden pass, conformance, unsafe grants, evidence completeness, denied actions (7d), policy changes (30d). Control-test panel (latest golden results, history, run button). Evidence-completeness list. Deterministic sample of recent decisions for testing (evidence checklist, links to events). Privileged-change and denial feed. |
| Morgan (governance) | Is the policy/score doing what we intend and is anything stale? | KPIs: active policy, confidence profile version, golden pass, conformance, SPEC match 154/154, unsafe grants. Decision mix and confidence distribution. Governance timeline (policy activations, profile activations with rationale, saved-not-applied revisions). Weights vs protective ceilings with the advisory-score caveat. Watchlist: stale golden run after policy change, saved revision not applied, low-confidence grant candidates. |

`organization.ROLES[...]['home']` becomes `dashboard` for all five roles and the UI shell gets a Dashboard workspace (tab id 1). Performance Center stays as the dataset-wide reporting page.

## 8. File ownership (edit only your own files)

| Workstream | Owns |
|---|---|
| W1 audit store | `audit_store.py`, `organization.py`, `tests/test_audit_store.py` |
| W2 verification process | `server.py` (session/verification/draft handlers only, until W3 starts), `verification_policies.py`, `drafting.py`, `policy_process.py` (new), `flow_lab.py` (minimal, only if required), tests for these (`tests/test_policy_process.py`, and edits to `tests/test_spec.py`, `tests/test_verification_policies.py`, `tests/test_flows.py`, `tests/test_enterprise.py` where behavior intentionally changed) |
| W3 server integration | `server.py` (audit instrumentation, new routes, middleware permission map, router includes, startup), `frontend/app.jsx`, `frontend/workspace-shell.jsx`, stubs (`golden_api.py`, `dashboard_api.py`, `frontend/dashboard.jsx`, `frontend/golden-cases.jsx`), role `home` defaults in `organization.py` (after W1 is finished) |
| W4 golden backend | `golden_runner.py`, `golden_api.py`, `tests/test_golden_runner.py` |
| W5 dashboards backend | `dashboards.py`, `dashboard_api.py`, `tests/test_dashboards.py` |
| W6 dashboards UI | `frontend/dashboard.jsx` (+ new `frontend/dashboard-*.jsx`, `frontend/dashboard.css`) |
| W7 audit UI | `frontend/audit-log.jsx`, `frontend/audit.css` |
| W8 golden UI | `frontend/golden-cases.jsx`, `frontend/golden.css` |
| W9 ticket policy UI | `frontend/verification.jsx`, `frontend/assistant-panel.jsx`, `frontend/demo.jsx`, `frontend/policy-control.jsx`, `frontend/policy-steps.css` (new), the ticket parts of `frontend/app.jsx` (`runVerification`, `check`, drafts wiring), and `tests/*.cjs` expectations for the UI it changes |

UI navigation contract set up by W3 so UI agents never share `app.jsx`:
`<Dashboard api boot user onNavigate onOpenTicket onOpenAudit />`, `<AuditRecords api user onOpen ticketFilter intent />` where `intent = {id, view:'activity'|'decisions'|'golden', filters:{q,category,action,actor_id,outcome,source,call_id,run_id,case_id,batch_id}, batchId?}` (apply it whenever `intent.id` changes), and `<GoldenCases api user onOpenAudit batchId />` rendered by the audit page's Golden tab.

## 9. Definition of done (every workstream)

Targeted tests written and passing; the full backend suite green at the end of your task (or failures proven unrelated and reported with evidence); UI code builds to a scratch output with no errors; behavior verified against the real code path, not only unit mocks; final report lists files changed, exact public interfaces other workstreams need, deviations, and anything left undone. No git operations. No secrets in output.

## Appendix A: Session view v2 and event sink

Written by W2 (verification process). Source of truth is the code: `server.py` (session machinery), `policy_process.py` (plan, draft context, independent derivation, conformance, sweep), `drafting.py`, `verification_policies.py`. Every JSON shape below was captured from the running code.

### A.1 What changed

- A session now executes the enabled policy graph as an ordered list of **steps** (the nodes of the evaluated path: trigger, sources, callback, approval, conditions, drafts, analyst review, record, route). `POST /api/sessions/{key}/step` executes exactly one. `check` and `run` are built on it.
- AI drafting is **inline and single**: a policy `draft` node generates one draft of its kind when its step executes (`drafting.draft_one`: one model request, or the template). The four-draft bundle, `drafting.draft_bundle`, the bundle semantics of `POST .../drafts` and `inline_drafts` are removed.
- Every run is checked for **conformance** to the enabled graph; `policy_process.sweep` does it for all 154 in-scope tickets.
- Golden-ready internals (`begin_session`, `advance`, `run_to_pause`, `confirm`, `session_view`, `discard_session`), `overrides` threading, a golden isolation flag, and `server.EVENT_SINK`.
- Public HTTP is otherwise unchanged. Fixture inputs (`overrides`, `golden`, `use_model`, `model_output`) are rejected with 422 (`extra='forbid'`); they exist only on the internal functions.

### A.2 Session view v2

`GET /api/sessions/{key}` and the responses of `POST /api/sessions`, `/step`, `/check`, `/run`, `/escalate` return the same object. **Every pre-existing key is unchanged** (`policy`, `policy_stale`, `session_id`, `confidence`, `work_item`, `done`, `dialed`, `evidence`, `next_gate`, `complete`, `required_gates`, `simulated_minutes`, `gates`, `result`) **except `inline_drafts`, which is removed.** `complete` still means "every gate check has run"; at that moment the durable receipt is committed and `result` becomes visible. New keys:

| Key | Meaning |
|---|---|
| `policy_steps` | Array of step objects (A.3). Before the checks finish it holds the steps already executed plus the next one; once `complete` is true it lists the whole remaining path as well. A step that has not run never carries an outcome. |
| `next_step` | The step at the cursor (same shape, status `next` / `in_progress` / `awaiting_analyst`) or `null` when no step is left. |
| `awaiting_analyst` | `true` when the process cannot continue without the analyst: the next step is analyst review, or every step ran and the decision still awaits confirmation (`receipt.human_decision == 'pending'`, e.g. the staged baseline). A staged gate that the analyst must trigger is NOT "awaiting analyst"; read `next_step.performed_by` for that. |
| `finished` | `true` when every step ran and `human_decision` is `approved` or `not_required`, or the analyst escalated. |
| `last_step` | The step that most recently ran (with its `draft` when it was a draft step); `status: "in_progress"` while the callbacks step still has HR numbers to dial. `null` before any step. |
| `drafts` | Map of drafts (A.5), `{}` when none. |
| `conformance` | Conformance report (A.6) once `complete` is true, otherwise `null`. |
| `model_calls` | `{claim, drafts, total}` model requests made by this session. |

`GET /api/tickets/{call_id}/view` (read-only) returns the same new keys empty (`policy_steps: []`, `next_step: null`, `awaiting_analyst: false`, `finished: false`, `last_step: null`, `drafts: {}`, `conformance: null`).

### A.3 `policy_steps[]`

```json
{"index": 5, "node_id": "callback", "type": "callback", "label": "Automatically verify HR numbers",
 "owner": "System · HR callback simulator", "gate": "callbacks", "performed_by": "system",
 "kind": null, "destination": null, "facet": null, "status": "in_progress",
 "detail": {"dialed": [{"number_type": "mobile_phone", "answered_by": "voicemail", "confirmed": false, "denied": false}]}}
```

A step that has run adds `port`, `port_label`, `summary`, `completed_at` and `detail` (and `draft` on draft steps):

```json
{"index": 1, "node_id": "hr", "type": "source", "label": "Resolve employee identity", "owner": "System", "gate": "identity",
 "performed_by": "system", "kind": null, "destination": null, "facet": null, "status": "done",
 "port": "matched", "port_label": "Matched", "summary": "One active employee matched.", "completed_at": "2026-12-01T22:30:44.387943Z", "detail": {}}
```

- `type`: `trigger | source | callback | approval | condition | draft | analyst_review | record | route`, plus two synthetic types: `guardrail` (`node_id: "@guardrail"`, the fail-closed step used when the claim or evidence could not be read, or when the canonical SPEC guardrail overrode the graph) and `analyst_override` (`node_id: "@analyst"`, the analyst's escalation).
- `status`: `done | in_progress | next | awaiting_analyst | pending | skipped` (`skipped` = replaced by an analyst escalation).
- `gate`: `identity | alerts | okta | contacts | callbacks | manager` for source, callback and approval steps, else `null`.
- `performed_by`: `analyst` for `analyst_review` and for gate steps of a **staged** policy (the analyst triggers them: `/step` or `/check`); `system` otherwise (an automated policy runs gates without waiting; the UI drives `/step` or `/run`).
- `kind`: the draft kind on `draft` steps (`teams | iam | soc | close_notes`); `destination`: the route / review destination (`grant | dana | soc | out_of_scope`); `facet`: `limits | proxy | condition` on condition steps.
- `detail` on a done step: gate facts the step produced (`open_alerts`, `qualifying_changes`, `proxy_events`), `dialed` (callbacks), `draft_key`/`draft_id`/`mode`/`model_calls` (drafts), `by` (review), `publication_id`/`policy_version`/`run_id` (record).
- The trigger step executes when the session starts (it is the claim extraction), so a new session already has `start` done and `next_step` = the first gate.
- The callbacks step takes one HR number per `/step` call and stays `in_progress` until every attempted number is dialed.

### A.4 Order of execution

Automated checks first, then (per the graph) draft, analyst review, record, route:

1. Gate steps run; when the last gate finishes the **decision receipt is committed** (SQLite `verification_runs`, outbox `decisions`, trace, ticket "Review required").
2. Steps after the gates run in graph order. Each later step re-commits the receipt so `receipt.steps`, `receipt.drafts` and `receipt.conformance` stay current.
3. Review paths (grants and K5 hand-offs): the process rests at `analyst_review` (`awaiting_analyst`). `POST .../acknowledge` or `.../grant` executes it, commits the approved decision, then runs record and route: the exception, the IAM/SOC mirror, the confirmation and the confirmed ticket state are written by the **route** step, after authenticated approval only.
4. Settled paths (R0, R2, R5, R7 under the December 1 policy): draft, record, route run without review; the mirror and the ticket hand-off are written by the route step.
5. Staged policies: after the last gate the remaining steps run automatically; the decision still awaits `acknowledge` / `grant` (`human_decision: pending`), exactly as before. A staged policy has no review step in its graph, so the analyst's acknowledgement is the approval: **a K5 hand-off (any IAM/SOC hand-off except the settled rules R0, R2, R5, R7) reaches its mirror only after that acknowledgement**, and the settled rules hand off when triggered (see FIX.2).

`confirm` requires every step before the review step to have run (else 409 "Complete the required workflow first.").

### A.5 Drafts

`drafts` is `{ "<key>": draft }` where `key` is the policy draft node id (e.g. `draft-manager`) or `kind:<kind>` for an explicit analyst draft:

```json
{"draft_id": "788e20ff-…", "key": "draft-grant", "node_id": "draft-grant", "kind": "close_notes", "subject": "Verification notes — INC5002338",
 "body": "…", "mode": "Template drafts — LLM not connected", "model_calls": 0, "generated_at": "2026-12-01T22:30:44.411419Z",
 "review_status": "pending", "explicit": false, "revision": 1, "step_index": 10}
```
`review_status` becomes `reviewed` (plus `reviewed_by`, `reviewed_at`) after a review. `mode` strings are unchanged from before: `AI drafts — review required`, `Template drafts — LLM not connected`, `Template drafts — LLM request failed`, plus `Template drafts — offline mode` for `use_model=False` runs. `model_calls` is 1 whenever a request was attempted (even when it failed; there is never a retry), else 0.

- A draft step generates its draft when it executes, from `policy_process.draft_context(kind, executed, ticket, request_type, cutoff)`: only steps that already ran. Teams: facts through the callback (never the manager outcome). Close notes: every completed check, `analyst_review: pending` unless a review step already ran. IAM/SOC: every completed check including the one that stopped the run. Context keys: `kind, ticket, request_type, callback_confirmed, workflow_status, analyst_review, steps_completed[{check,result}], exception_minutes, authenticators`; no raw HR, security or callback records, numbers, names or free text.
- Teams drafts therefore exist only on paths that reach the manager step; an R2/R3 stop has none.
- Outbox: each generation appends a `drafts` row (run_id, draft_id, call_id, node_id, kind, mode, review_status, model_calls, subject, body, generated_at, explicit, revision); each review appends a `draft_reviews` row (key = draft_id + hash of the reviewed wording). Never for golden sessions.

**`POST /api/sessions/{key}/drafts`** body `{"node_id": "..."}` or `{"kind": "teams|iam|soc|close_notes"}` generates or **regenerates exactly one** draft and returns the draft object plus a `drafts` map. Regeneration uses only the facts available to that draft's own step. Resolution: a `node_id` must be a draft step that already ran. A `kind` regenerates the latest executed draft step of that kind; if the policy has a draft step of that kind that has not run, 409; if the policy has none (the 11-30 baseline) it creates an explicit draft keyed `kind:<kind>` once the action step it belongs to has been reached: `teams` when the manager step is next or done, `close_notes` when the decision is a grant, `iam` when it is IAM review, `soc` when it is SOC. Errors: 422 neither/unknown kind or mismatch, 409 step not reached (one message for every unreached case, so the path is not revealed) or stale policy.

**`POST /api/sessions/{key}/drafts/review`** body `{"node_id"|"kind", "subject", "body"}` records the analyst's reviewed wording and returns `{run_id, draft_id, call_id, node_id, kind, subject, body, reviewed_by, review_status: "reviewed", external_action: "none"}`. 409 when no such draft exists.

### A.6 Conformance

`policy_process.conformance(document, result, process)` returns (also `session.conformance` and `receipt.conformance`):

```json
{"status": "conforms", "complete": false,
 "checks": [{"id": "path", "label": "Policy steps executed in the graph order", "status": "pass", "detail": "The executed steps follow the graph path (11 of 14)."}],
 "expected_path": ["start", "hr", "…", "review"], "executed_path": ["start", "hr", "…", "draft-grant"],
 "deviations": [{"id": "path", "label": "…", "detail": "step 7: the graph requires draft-manager, the process ran manager"}],
 "policy": {"flow_id": "…", "name": "12-01-2026 Verification Exception Policy", "version": 1, "publication_id": "…"}}
```
`status` is `conforms | deviates` (any `fail`); `complete` is true once the process has finished. Check ids, in order: `path`, `gates`, `callbacks`, `manager_request`, `drafts`, `analyst_review`, `handoff`, `record`, `destination`, `evidence`, `guardrails`. Check status is `pass | fail | info` (`guardrails` is `info` when an override applied).

- **Independence.** `derive_expected` walks the policy document from the trigger using only the ticket's evidence (identity, alerts, contact changes, Okta, callback and manager evidence, claim limits, connector availability captured at evaluation). It does not use `flow_lab.simulate` or the recorded `flow_run` trace. The process side comes from what the machinery recorded and, wherever it can be read back, from the real artifact (FIX.1): executed step entries, dialed numbers, the outbox rows READ BACK FROM THE FILES for a session that persists (the machinery's own per-session ledger is kept, and diffed against the files by the `evidence` check; an isolated golden or sweep session must find nothing in the outbox), drafts with the check list the generator was actually given and the model requests that actually left the process, the receipt's policy stamp.
- Checked: gates and nodes in graph order; callbacks dialed only when the graph reaches the callback step, in HR order (none after an R3 stop); a manager request only when the manager step ran; the set of automatic drafts equals the visited draft nodes, one request each, prior facts only; analyst review iff a review node is on the path and `human_decision` agrees; hand-off mirrors only after approval and after the record step; record steps present and stamped with the enabled publication id and version; final destination equals the route node.
- **Analyst escalation** is an explicit, always-allowed override: steps that ran before it must match the graph, the rest are `skipped`, and `guardrails` reports it. **Fail-closed** (claim or evidence unreadable, `model_output`/`read_error` fixtures) and a **canonical guardrail override** (the evaluation marked `flow_run.guardrail_stop`: the graph would grant what the canonical SPEC refuses) both use the synthetic `@guardrail` step followed by the policy's own review tail, and are reported in `guardrails` (status `info`), never hidden.
- A mismatch that is not one of those is a deviation, and the tests prove each check can fail.

**Sweep.** `server.conformance_sweep(force=False, call_ids=None)` runs all 154 in-scope tickets through the real stepping machinery under the enabled policy, offline and non-persisting (template drafts, no model call even if a key is configured, no outbox, no `verification_runs`, no ticket write, no events; review paths are confirmed in memory so the whole process is checked). About 5 s, cached per publication id and a signature of connector versions (and `call_ids` when given). Returns:

```json
{"status": "ok", "policy": {"flow_id": "…", "name": "…", "version": 1, "publication_id": "…", "revision": 1, "execution_mode": "automated_post_check"},
 "generated_at": "…Z", "duration_ms": 5326, "total": 154, "conforms": 154, "deviates": 0, "errors": 0,
 "by_rule": {"PASS": {"total": 138, "conforms": 138}, "R3": {"total": 4, "conforms": 4}},
 "by_decision": {"grant": 138, "dana": 10, "soc": 6}, "unsafe_grants": [],
 "checks": {"path": {"label": "…", "pass": 154, "fail": 0, "info": 0}},
 "deviations": [{"call_id": "…", "ticket": "…", "rule": "…", "decision": "…", "steps": 14, "unsafe": false, "status": "deviates", "failed": [{"id": "…", "label": "…", "detail": "…"}]}],
 "error_cases": [{"call_id": "…", "error": "…"}], "method": "…", "cached": false}
```
`{"status": "unavailable", "reason": "No verification policy is enabled.", ...}` (zeroed counts) when no policy is enabled. `policy_process.sweep(run_case, call_ids, snapshot, *, signature, force)` is the aggregator, `policy_process.latest(publication_id)` returns the cached result without computing (for read-only consumers such as dashboards), `policy_process.clear_cache()`. **W3**: `GET /api/policy/conformance` (`audit:read`) can return `server.conformance_sweep(force=request.query_params.get('refresh')=='1')`; record `conformance.sweep_completed` from its result.

### A.7 Receipt additions

`receipt.drafts` (the `drafts` map, redacted), `receipt.steps` (`[{index, node_id, type, gate, port, at}]`, executed steps in order) and `receipt.conformance`, stored in `verification_runs` and mirrored to the outbox `decisions` row written when the checks finish. They are refreshed by every later step (SQLite), so the durable record always reflects the process so far. `receipt.human_decision` semantics are unchanged (`pending | approved | not_required`).

### A.8 Endpoints

| Endpoint | Change |
|---|---|
| `POST /api/sessions` | Same body. Returns the v2 view with the trigger step already executed. |
| `POST /api/sessions/{key}/step` | New. No body. Executes exactly the next step; 409 at analyst review ("Analyst review is next…") or when no step is left; 409 stale policy. Returns the v2 view. Permission `tickets:work` (default POST rule). |
| `POST /api/sessions/{key}/check` | Same body and errors. Runs the automatic steps ahead of the gate, then the gate (one HR number for callbacks), then, after the last gate, the automatic steps up to the next analyst step. |
| `POST /api/sessions/{key}/run` | Steps until the process needs the analyst (analyst review, or confirmation of a finished staged run) or has finished. |
| `POST /api/sessions/{key}/drafts` | Changed: one draft per call (A.5). An empty body is 422 (the old UI's "Generate message drafts" button needs W9's migration). |
| `POST /api/sessions/{key}/drafts/review` | Changed: `{node_id|kind, subject, body}` (A.5). Permission `drafts:review`. |
| `POST .../acknowledge`, `.../grant` | Same bodies, permission checks, status codes and receipt response. Now execute the review, record and route steps. Idempotent; a failed mirror write resumes from the committed approval without duplicating the exception. |
| `POST .../escalate` | Same. Now records an `@analyst` step and marks the rest `skipped`; 409 once the run is confirmed **or has finished** (a settled run that completed without review is confirmed too). |

### A.9 Internal functions (for the golden runner, not HTTP)

All in `server.py`; they read the module-level `workspace` and `data` at call time, so tests that replace `server.workspace` keep working. Refusals raise `server.ProcessError` (a subclass of `fastapi.HTTPException`: read `.status_code` and `.detail`).

```python
begin_session(actor_user, call_id, *, analyst_name=None, overrides=None, golden=None, use_model=True, identity_session=None, pinned=None) -> session_key   # pinned={'policy': state(include_document=True), 'connections': connectors.snapshot(..)}: run under that publication and connection snapshot
advance(key) -> step                      # executes exactly one step; returns its public form (a callbacks step may come back in_progress)
run_to_pause(key, max_steps=120, view=True) -> session_view | None   # until awaiting_analyst or finished
confirm(user, key, *, analyst_confirmed, callback_confirmed=False, grant_only=False) -> receipt   # user is a user dict with .permissions
escalate_session(user, key) -> receipt
generate_draft(user, key, *, node_id=None, kind=None) -> draft + drafts map
review_draft_text(user, key, *, subject, body, node_id=None, kind=None) -> review record
session_view(key) -> view                 # A.2
discard_session(key) -> bool
conformance_sweep(force=False, call_ids=None) -> sweep result
```

- `actor_user`: a dict with `id`, `name`, `role` (the harness actor `golden.harness`). `confirm` needs `permissions` to include `exceptions:confirm` for grants.
- `overrides`: fixture keys `short_transcript`, `claimed_employee_id`, `claimed_name`, `close_notes`, `manager_reply`, `manager_absence`, `manager_status`, `model_output`, `read_error`. Threaded through claim extraction, `verification_policies.evaluate(store, data, snapshot, call_id, analyst, claim_result, overrides=None)` and every canonical re-evaluation including the pre-grant recheck. The dict is copied, so the caller may reuse it.
- `golden={'batch_id': …, 'case_id': …}`: the session never calls `workspace.record_verification`, writes no `verification_runs` row, no outbox stream, no trace file, never bumps a ticket version; the exception proposal stays in `view['result']['receipt']['exception']`. Golden sessions have no identity session, so HTTP returns 404 for them. `{'sweep': True}` is the silent variant the sweep uses. `use_model=False` forces the offline claim parser and template drafts even when a key is configured.
- Recipe: `key = begin_session(harness, call_id, overrides=…, golden={'batch_id': b, 'case_id': c}, use_model=False)`, `view = run_to_pause(key)`; if `view['awaiting_analyst']`: `confirm(harness, key, analyst_confirmed=…, callback_confirmed=True)` (a `ProcessError` 403 is the refusal for "direct grant without analyst confirmation"); `view = session_view(key)`; `discard_session(key)`. Compare `view['result']['trace']` step names with `evaluations.expected_steps`; the policy path is `view['conformance']['executed_path']`; drafts metadata is `view['drafts']`; model requests are `view['model_calls']`.

### A.10 Event sink

`server.EVENT_SINK` is `None` or a callable taking one dict. W3 connects it to `audit_store` (`server.EVENT_SINK = fn`); `server.py` never imports `audit_store`. It is called synchronously, after the side effect succeeded, with the session lock held: keep it fast. An exception raised by the sink is swallowed and counted in `server.SINK_FAILURES`; it never reaches business code. Sweep sessions emit nothing.

Payload keys, always all present: `kind, actor, session_key, run_id, call_id, ticket, source, case_id, batch_id, summary, details`. `actor` is `{id, name, role}` (the signed-in user, or the harness actor); `source` is `live` or `golden`; `case_id`/`batch_id` are set for golden sessions; `summary` is one human sentence; `run_id` is the receipt run id at that moment (an analyst escalation starts a new run id; `escalated.details.previous_run_id` links them). `session_key` is a bearer-style handle: do not persist it in audit `details`. Every `details` also carries `occurred_at` (the moment the step really happened; the audit store stamps an event when it is written). Events of a step are staged and sent only after the step is durable, so a step that fails and is retried never leaves a phantom or duplicate event. `confirmed` and `escalated` carry `ticket_assignment {group_id, assigned_to, status, verification_state}` (where the hand-off put the ticket). No event contains phone numbers, addresses, draft bodies or raw evidence.

| `kind` | When | `details` | Suggested audit action |
|---|---|---|---|
| `started` | session begins | `policy{flow_id,name,version,publication_id,fingerprint,revision,execution_mode}, claim_mode, claim_model_calls, use_model` | `verification.started` |
| `step_completed` | a step finished | `step_index, node_id, type, port, summary, gate` | `verification.step_completed` |
| `callback_dialed` | one HR number dialed | `number_type, answered_by, confirmed, denied, attempt` | `verification.callback_dialed` |
| `draft_generated` | a draft generated or regenerated | `node_id, kind, draft_id, mode, model_calls, chars, body_sha256, explicit, revision` | `verification.draft_generated` |
| `draft_reviewed` | analyst reviewed wording | `node_id, kind, draft_id, chars, body_sha256` (hash of the body alone, as in `draft_generated`), `subject_sha256, edited, generated_body_sha256` | `verification.draft_reviewed` |
| `completed` | the decision is committed and the process first rests (at analyst review, or finished) | `rule, decision, outcome, policy{flow_id,name,version,id,execution_mode}, confidence{score,band,profile_version}, conformance, human_decision, awaiting_analyst, steps` | `verification.completed` |
| `confirmed` | approval done and the following steps ran | `human_decision, callback_classification_confirmed, exception{minutes,authenticators,starts,expires}|null, conformance` | `verification.confirmed` (and `verification.exception_proposed` when `details.exception` is set) |
| `confirmation_refused` | a confirmation attempt was refused (403 or 409) | `reason, status_code, analyst_confirmed, callback_confirmed, grant_only` | `verification.confirmation_refused` (outcome `denied`) |
| `escalated` | the analyst escalated | `rule: "ANALYST", decision: "dana", previous_run_id, skipped_steps, conformance` | `verification.escalated` |

### A.11 Behaviour notes and deviations (W2)

- `policy_steps` hides the future path until the checks have finished (a pending step shows structure only), so the UI cannot reveal an outcome before the evidence runs; `required_gates` (existing) still leaks the gate count and is unchanged.
- `begin_session` returns the session key (not a view) and accepts one extra keyword, `identity_session`. `run_to_pause` accepts `view=False`.
- `POST /step` is allowed in both modes; "staged requires the analyst to trigger gate steps" is expressed as `performed_by: "analyst"` on those steps (the UI shows run buttons), while `/run` remains the analyst's explicit "run everything" action as before.
- The IAM/SOC mirror and the confirmed ticket state of settled paths now happen at the route step instead of the moment the checks finish; the receipt, callbacks, manager request, decisions row and trace are still written when the checks finish.
- `verification_policies.evaluate` captures one connector snapshot, stores its availability inputs as `result.connection_state`, and after a canonical guardrail override reports the canonical result's visited gates. `verification_policies.compile_policy` caches by document content; `verification_policies.revision(store)` is a cheap revision read.
- No separate `exception_proposed` event kind: it is `confirmed` with `details.exception`.
- Replaced tests: `tests/test_spec.py` `test_drafts_cached_and_no_side_effect`, `test_one_model_request_for_all_drafts_without_tools_or_raw_evidence`, `test_invalid_or_failed_draft_request_falls_back_without_retry`; `tests/test_verification_policies.py` `test_k5_handoff_waits_for_approval_and_r3_never_calls` (its `inline_drafts` assertion). New: `tests/test_policy_process.py`.


## Appendix W1: audit store notes and deviations (W1)

The section 4 contract is unchanged. This records the exact shapes other workstreams rely on and where `audit_store.py` adds to or tightens the contract. Tests: `tests/test_audit_store.py`.

### W1.1 Shapes

- **Event dict** (from `append`, `get`, `query`, `export_rows(flatten=False)`): `seq, event_id, recorded_at, actor_id, actor_name, actor_role, category, action, outcome, summary, target_type, target_id, ticket, call_id, run_id, case_id, batch_id, source, details, legacy_key, prev_hash, hash`. `details` is an object. `recorded_at` is always `YYYY-MM-DDTHH:MM:SS.ffffffZ`, so text order is time order.
- **`query`** returns `{events, total, facets, next_before_seq}`. `facets` is `{category, action, actor, outcome, source}`, each a list of `{value, count, label}` (`action` entries also carry `category`), sorted by count then value; `action` and `actor` are capped at 20. `total` and `facets` describe the whole filtered set (cursor and limit ignored). A filter value may be a list (any of). `q` is a case-insensitive substring search where every whitespace-separated word must match somewhere in summary, action (and its catalog label), actor id or name, ticket, call, run, case, batch or target id. A date-only `until` includes that whole day. Bad dates or numbers raise `ValueError`; unknown filter names raise `ValueError` (`TypeError` for unknown `query` keywords). W3 adds `catalog` (`audit_store.CATALOG`; `audit_store.CATEGORIES` maps category id to label) to the HTTP response.
- **`verify`** returns `{valid, events, head_seq, head_hash, first_break, checked_at, write_failures}`. `first_break` is `null` or `{seq, event_id, reason, detail}` with `reason` one of `seq gap`, `prev_hash mismatch`, `hash mismatch`, `head mismatch`. `head_seq` and `head_hash` describe the last stored event; record `head_hash` somewhere external to anchor the chain. It reads one snapshot and costs about 40 microseconds per event (3.9 s for 100,000), so cache or throttle it on busy pages.
- **`backfill(store, root)`** returns `{imported, skipped, already_run, sources: {stream: {imported, skipped, note?}}, summary_event_id}` (`summary_event_id` is absent when `already_run` is true); `root` is the folder that contains `outbox/` (`audit.ROOT`), and a folder that directly holds the `*.jsonl` streams also works.

### W1.2 Additions and deviations

1. **Derived read model.** Besides `audit_events`, `audit_head` and `audit_migrations`, the store keeps `audit_combo` (a dictionary of distinct category/action/actor/outcome/source tuples) and `audit_search` (one compact row per event). They are written in the same transaction as the event and keep `query` (filters, total, facets) at 5 to 36 ms for 100,000 events (free text, which scans the compact search rows once, about 75 to 100 ms). They hold nothing that is not in `audit_events`; `audit_store.reindex(store)` rebuilds them and `ensure_store` does so when the row counts differ. Read events through `query`, `get` and `events_for_run`, not these tables.
2. **`actor_role` is the role label** (`IAM lead`, `System`, `Automated harness`), resolved from `organization.ROLES`. Use `actor_id` for logic.
3. **Live workspace events also carry a `legacy_key`**: `workspace_events:<id>`. That is what keeps `backfill` from importing a row that was already audited live. Other import keys: `<stream>:<_record_key>`, `verification_runs:<run_id>` (also for runs found only in the decisions stream) and `verification_escalated:<run_id>`; `audit_store.legacy_key(stream, key)` builds them.
4. **`append` arguments.** `category` and `summary` are optional (category comes from `CATALOG`, unknown actions are filed under `system`; the summary falls back to the catalog label). An empty action, an unknown `category`, `outcome` or `source`, or an unparsable `recorded_at` raises `ValueError` before anything is written; `record` turns that into a counted failure.
5. **Redaction is applied after bounding.** `claims.redact` takes quadratic time on long unbroken runs of word characters (16,000 characters: 2.5 s; 200,000: minutes), so summary and details are bounded first: unbroken runs over 256 characters become `... [value shortened]`, strings over 20,000 characters, lists over 1,000 items and keys over 200 characters are cut. String values under credential-looking keys (`password`, `token`, `authorization`, `cookie`, `api_key`, `secret`, not `*_ref`) are stored as `[credential redacted]`. Details above 16 KB are shortened further and gain `_truncated: {original_bytes, limit_bytes, note}`.
6. **More triggers than the contract names.** Besides blocking UPDATE and DELETE of `audit_events`, a BEFORE INSERT trigger only accepts `head.seq + 1` (so `INSERT OR REPLACE` cannot rewrite history), and `audit_head` cannot be deleted, re-inserted or moved by anything other than +1. `ensure_store` restores dropped triggers. These are a first line of defence; `verify` is the control.
7. **Locking and snapshots.** `append`'s first statement is a no-op `UPDATE audit_head`, which takes the write lock before the head is read; the rest runs in a SAVEPOINT so a failed append leaves no partial state. The caller's transaction commits or rolls back the event together with the business change. `query` and `verify` read one snapshot, so total, facets and page always agree while events keep arriving. `ensure_store` only reads when every audit object already exists (opening a `Workspace` never waits for a writer) and creates a new store in a single transaction.
8. **`export_rows(store, *, limit=None, order='desc', flatten=True, **filters)`** streams in batches of 500 with a short-lived connection per batch (safe to consume from a streaming response thread) and is bounded to the newest event present when it was called. `flatten=True` yields CSV-ready dicts (`audit_store.EXPORT_COLUMNS`, `details` as a canonical JSON string, cells starting with `= + - @` get a leading apostrophe against spreadsheet formula injection); `flatten=False` yields events as `query` returns them (use it for JSON lines or to re-verify hashes). Filters are validated when called, rows are produced lazily.
9. **Other helpers:** `set_ticket_resolver(fn)` (call id to INC number; W3 should register `lambda call_id: data.tickets[call_id]['number']` at startup so events that only know the call id still get `ticket`), `failure_count()`, `reindex(store)`, `legacy_key(stream, key)`, `workspace_event(...)`, `compute_hash(row)`, `canonical_json(value)`.
10. **Do not call `record` inside an open transaction on the same database**: it waits for that transaction's lock and fails after 10 s (counted in `write_failures`). Inside a transaction use `append(db, ...)`. `Workspace._event` already audits every workspace mutation; do not record those again.
11. **Backfill.** One transaction (all or nothing). The `audit_migrations` row `backfill-v1` makes later calls no-ops: outbox rows written after the first import are mirrors of events that are audited live, so they are deliberately not imported. Imported `verification.completed` events carry the conformance result stored in the receipt when there is one (`{status, deviations: [check ids]}`) and `{status: "not_evaluated"}` for older receipts, plus the human decision as it was at completion (`final_human_decision` when it changed later); notes and draft reviews store `chars` and `sha256`, never the text. Deliberately skipped (reason in the return value and in the `audit.imported` event): `escalations` and `soc_routes` (duplicate the decision and confirmation), `manager_requests` (folded into the completed event), decisions rows whose run is in `verification_runs`, unknown streams and unparsable lines. Legacy runs have no started or per-step events because those were never recorded. Imported events keep their original timestamps but are appended when the import runs, so on a database that already holds live events the imported block sits after them in `seq` order (`query` orders by `seq`); call `backfill` before the first live write, as the startup handler should.
12. **Honest limit.** Tamper-evident, not tamper-proof: anyone who can rewrite the SQLite file can recompute every hash and the head. Anchor `head_hash` externally if that matters.


## Appendix W3: server integration of the audit log, routes, startup and the UI shell (W3)

Source of truth is the code (`server.py`, `golden_api.py`, `dashboard_api.py`, `frontend/app.jsx`, `frontend/workspace-shell.jsx`). Tests: `tests/test_audit_integration.py`.

### W3.1 Session events in the audit log

`server.EVENT_SINK = server.audit_sink` is installed at import (a callable, not a write). `server.sink_events(payload)` maps each sink payload onto `audit_store.record` arguments. `category` is always `verification`, `target_type` is `verification_run` (`draft` for `draft_reviewed`, target id = draft id), `source` is `live` or `golden`, `case_id`/`batch_id`/`run_id`/`ticket`/`call_id` come from the payload, and `session_key` is never copied.

| sink `kind` | audit action | outcome |
|---|---|---|
| `started` | `verification.started` | success |
| `step_completed` | `verification.step_completed` | success |
| `callback_dialed` | `verification.callback_dialed` | success |
| `draft_generated` | `verification.draft_generated` | success (the mode, including a failed model request that fell back to the template, is in `details.mode`) |
| `draft_reviewed` | `verification.draft_reviewed` | success |
| `completed` | `verification.completed` | **failure** when `details.conformance == 'deviates'` or `details.rule == 'ERROR'`, else success |
| `confirmed` | `verification.exception_proposed` (only when `details.exception`; details `{minutes, authenticators, starts, expires, simulated: true}`) **then** `verification.confirmed` | success |
| `confirmation_refused` | `verification.confirmation_refused` | **denied** |
| `escalated` | `verification.escalated` | success |

Actors: the signed-in user for live sessions; `golden.harness` (stored as name `Golden-case harness`, role `Automated harness`) for golden ones. **`server.tag_batch(batch_id, **details)` / `server.untag_batch(batch_id)`**: details merged into the `details` of every golden event of that batch (never overriding a payload key). W4 registers `triggered_by={'id','name','role'}` so the signed-in user who started the run is on every event (the sink payload has no field for it). At most 100 tags are kept.

**One commit per operation.** `server.lock` is now `AuditedLock` (a re-entrant lock). Events emitted while it is held are buffered per thread and written in ONE transaction just before the outermost hold is released (`server.write_audit_batch`). If that transaction fails nothing from it is kept and the events are retried one by one through `audit_store.record`, so each failure is counted in `write_failures` and one bad event never takes the rest of its operation down. Events are stamped when written, so `seq` order equals time order. Outside the lock (sign-in, denials, exports) each event is recorded at once.

### W3.2 Instrumented paths and the no-double-recording rule

`Workspace._event` already audits (atomically, fail-closed, `legacy_key` `workspace_events:<id>`): access update, ticket assignment, policy enable / disable / save, connector update / check, confidence activation, reviewed action execution, agent draft generation. W3 records none of these again; `tests/test_audit_integration.py::NoDuplicateTests` proves that each of those HTTP actions adds exactly one audit event and exactly one `workspace_events` row. Everything W3 added is **fail-open**: `audit_store.record` never raises, a lost event is counted (`verify()['write_failures']`, `GET /api/audit/integrity`, `GET /api/health`) and the request carries on.

| Path | Audit event | Notes |
|---|---|---|
| `POST /api/auth/sign-in` | `auth.sign_in` (success) | actor = the account signed in; `details {method:'account picker', role, primary_group, replaced_session_user}`; `legacy_key identity_events:<outbox key>`; the legacy outbox row is still written |
| first `GET /api/bootstrap` with no cookie | `auth.sign_in` (success) | `details.method == 'automatic first launch'` (a session now exists) |
| `POST /api/auth/sign-in` for an unknown or inactive account | `auth.sign_in` (**denied**) | actor = the account signed in on the request, else `anonymous` ("Unauthenticated visitor", role "No session"); `target_type account`, `target_id` = attempted id (bounded, redacted); `details {attempted_user_id, reason: 'no such account' or 'the account is inactive', signed_in_as}`; the response stays the generic 403 and there is no second `access.denied` |
| `POST /api/auth/sign-out` | `auth.sign_out` | actor = the account that signed out; nothing is recorded when there was no session |
| `POST /api/tickets/{call_id}/notes` | `ticket.note_added` | `details {note_id, chars, text_sha256, redacted}` (size and hash of the stored, redacted text; never the text); `legacy_key ticket_notes:<note_id>`; replaying a note id records nothing |
| `POST /api/export` | `report.exported` | `details {report, format:'zip', filename, bytes, golden_cases, batch_cases, spec_matches, golden_pass, unsafe_grants}` |
| `GET /api/audit/export` | `audit.exported` | recorded when the stream ends (see W3.3) |
| session steps, drafts, draft review, confirmation, escalation | see W3.1 | including `POST .../drafts/review` |
| a conformance sweep that actually ran (`server.conformance_sweep`) | `conformance.sweep_completed` | outcome **failure** when any ticket deviates, errored, or ended in an unsafe grant; `details {policy, total, conforms, deviates, errors, unsafe_grants, unsafe_grant_cases, by_decision, deviating_cases[<=25], duration_ms, forced, subset, execution}`; a cached answer records nothing; actor = the requesting user, else `system` (source `system`) |
| HTTP 403 on an authenticated session | `access.denied` (**denied**, category `security`) | see below |
| process start | `audit.imported` (once), `system.started` | see W3.4 |

Read state (`/api/tickets/{id}/read`), simulations (`/api/flows/validate|test|impact`, `/api/confidence/preview`, `/api/evaluate`, `/api/suite`, `/api/actions/preview`) and every GET except the audit export change nothing and record nothing.

**`access.denied`.** One event per HTTP 403 on an authenticated session. 401s are never recorded, and neither are the request-hygiene 403s that precede identity (non-loopback host, missing console header, cross-origin). Sources: the middleware permission check (`permission_held: false`) and every `HTTPException(403)` raised inside a handler (`Denied` through `workspace_error`, a refused HR-number dial, a spoofed analyst name; `permission_held: true`), caught by an exception handler. `details {method, path, required_permission, permission_held, reason, status_code}`, `target_type endpoint`, `target_id 'METHOD /path'`, `outcome denied`, `source live`. `path` never contains a session key (`/api/sessions/{key}/check`). A refusal that already has its own event is not recorded twice: denied sign-ins (`auth.sign_in`) and refused confirmations (`verification.confirmation_refused`, which also covers a role without `exceptions:confirm`) set `exception.audited = True`.

### W3.3 Audit HTTP API (permission `audit:read` for all)

- `GET /api/audit/events?q&category&action&actor_id&outcome&source&call_id&ticket&run_id&case_id&batch_id&since&until&limit=50&before_seq` returns `{events, total, facets:{category,action,actor,outcome,source:[{value,count,label,(category)}]}, next_before_seq, catalog:{action:{label,category}}, categories:{category:label}}`. `category`, `action`, `actor_id`, `outcome` and `source` accept repeated or comma-separated values (any of); the rest are single values; blank parameters mean "not given"; `limit` is clamped to 1..200 by the store; bad dates or non-integers are 422.
- `GET /api/audit/events/{event_id}` returns `{event, related}`. `related` is every event with the same `run_id` **including this one**, oldest first, at most 200 (`[]` when the event has no run); 404 for an unknown id.
- `GET /api/audit/integrity[?refresh=1]` returns the `verify()` result plus `{sink_failures, cached, age_seconds}`. The chain is recomputed at most once per `server.INTEGRITY_TTL` (15 s) and a forced refresh at most once per `server.INTEGRITY_MIN_INTERVAL` (2 s); `write_failures` is always live. Dashboards should call `server.audit_integrity(force=False)` (passed to them as `integrity`), never `audit_store.verify`.
- `GET /api/audit/export?format=csv|jsonl&<same filters>` streams a download (`Content-Disposition: attachment; filename="calderwick-audit-YYYYMMDD-HHMMSS.<format>"`), newest first, at most `server.AUDIT_EXPORT_CAP` = 50,000 events. Headers: `X-Audit-Matching` (events matching the filters), `X-Audit-Cap`, `X-Audit-Truncated`. CSV: `audit_store.EXPORT_COLUMNS`, `details` as a JSON string, formula cells neutralised. JSONL: one event per line with `details` as an object; recompute `audit_store.compute_hash({**row, 'details': audit_store.canonical_json(row['details'])})` to re-verify a row against its `hash`; consecutive rows link (`newer.prev_hash == older.hash`). The `audit.exported` event is recorded when the stream ends (also when the client stops early): `details {format, filters, matching, rows, cap, truncated, completed, newest_first, first_seq_sent, last_seq_sent, filename}`. The file therefore never contains its own export, and `rows` is what was actually delivered. A bad `format` or date is 422 before anything is recorded.
- `GET /api/policy/conformance[?refresh=1]` returns `server.conformance_sweep(force, actor=<user>)` (A.6); about 5 s when computed, instant when cached.
- `GET /api/audit` keeps its shape `{records:[...]}`; every record gains `source`: `imported` for runs brought in by the legacy import, `live` for the rest (golden sessions write no receipt, so they can never appear).
- `GET /api/health` keeps its keys and adds `audit: {events, available, write_failures, sink_failures}` (`events` is the head sequence number; `available` is false when the audit tables cannot be read).

Middleware permission map (`server.required_permission(path, method)`), new entries: `/api/audit/*` and `/api/policy/conformance` need `audit:read`; `POST /api/golden/*` needs `golden:run`, other `/api/golden/*` methods need `audit:read`; `/api/dashboard` needs `reports:read`.

### W3.4 Startup

`server.lifespan` runs `server.startup_audit()` in a worker thread once per process start (a TestClient used as a context manager runs it; a plain TestClient does not; importing the module writes nothing). It runs `audit_store.ensure_store`, `audit_store.backfill(workspace, audit.ROOT)` (a no-op after the first run), then records `system.started` (`source system`, outcome `info`, `details {spec, calls_loaded, policy, claim_mode, legacy_import:{imported, skipped, already_run} or {error}}`). A failed import never stops the server: it is retried at the next start and reported in `legacy_import.error`. `audit_store.set_ticket_resolver` is registered at import (and again at startup), so events that only know a call id get their `ticket`.

### W3.5 Stubs for other workstreams

`golden_api.py` (W4 replaces) and `dashboard_api.py` (W5 replaces) each export `router` and `configure(**deps)`. `server.py` calls `configure(**server.golden_deps())` / `configure(**server.dashboard_deps())` and includes both routers. Every dependency is late-bound (looked up when called), so tests that monkeypatch `server.workspace`, `server.data` or an internal function are honoured. These modules must not import `server`.

- golden deps: `workspace()`, `data()`, `confidence_sources()`, `policy_state(include_document=False)`, `begin_session`, `advance`, `run_to_pause`, `confirm`, `escalate_session`, `generate_draft`, `review_draft_text`, `session_view`, `discard_session`, `conformance_sweep` (Appendix A.9), `process_error` (the `ProcessError` class), `record(**fields)` (audit record; never raises; returns the event or None), `tag_batch(batch_id, **details)`, `untag_batch(batch_id)`, `harness_actor()` (`{id:'golden.harness', name, role:'analyst', role_label:'Automated harness', permissions: analyst permissions incl. exceptions:confirm}`), `integrity(force=False)`.
- dashboard deps: `workspace()`, `data()`, `confidence_sources()`, `policy_state(include_document=False)`, `audit_query(**filters)`, `integrity(force=False)`, `sweep_latest(publication_id)`, `conformance_sweep(force, call_ids, actor)`, `imported_runs()` (set of run ids brought in by the legacy import), `scenario_now()`.
- Stub routes: `POST /api/golden/run` is 501; `GET /api/golden/latest` returns `{batch: null}`; `GET /api/golden/batches` returns `{batches: []}`; `GET /api/golden/batches/{id}` is 404. `GET /api/dashboard` returns the section 7 envelope with `kpis: []` and `sections: {}`; `persona` is the server-side role id (`analyst`, `iam_lead`, `security_analyst`, `auditor`, `governance`).

### W3.6 UI shell contract

- Workspace tab ids: `Dashboard 1` (first in the Workspace group, icon `grid`), `Tickets 0`, `Policy lab 2`, `Audit Log 3`, `Performance Center 4`, `People & access 5`, `Connectors 6`. `frontend/workspace-shell.jsx` exports `TAB_IDS = {dashboard:1, tickets:0, policy:2, audit:3, performance:4, people:5, connectors:6}` (the names a dashboard `link.tab` and a role `defaults.home` use) and `homeTab(home)` (unknown names fall back to the dashboard).
- Every role's `home` is `dashboard`; the queue and performance scopes are unchanged. `frontend/confidence.jsx` now picks Morgan's Policy Lab view from `boot.identity.role === 'governance'` instead of `defaults.home === 'policy'` (otherwise Morgan would have lost the Confidence framework default).
- `app.jsx` renders `<Dashboard api boot user onNavigate={navigate} onOpenTicket={openTicket} onOpenAudit={openAudit} />` for tab 1. `openAudit(intent = {})` navigates to the Audit Log and sets `auditIntent = {...intent, id: <uuid>}`; the intent is cleared whenever the user leaves tab 3 and on identity change. `<AuditRecords api user onOpen ticketFilter intent={auditIntent} />` applies the intent whenever `intent.id` changes (including on mount). `intent = {view:'activity'|'decisions'|'golden', filters:{q,category,action,actor_id,outcome,source,call_id,run_id,case_id,batch_id}, batchId?}`.
- `frontend/dashboard.jsx` and `frontend/golden-cases.jsx` are placeholders (`export function Dashboard`, `export function GoldenCases({api,user,onOpenAudit,batchId})`); their replacements keep those names and props.

### W3.7 Deviations and notes

1. **`AuditedLock` batching** and the `tag_batch` hook are additions to the contract. Measured here: a full Kim run (start, run, confirmation) costs about 60 to 100 ms of audit overhead, against roughly 0.7 s if every event were its own commit (about 33 ms per commit on this machine).
2. `server.conformance_sweep` takes an optional `actor` (user dict) and records `conformance.sweep_completed`; its other behaviour is W2's.
3. Two files outside the W3 list were touched because the change required it: `frontend/confidence.jsx` (one token, above) and `tests/test_flow_agent.py::test_endpoint_permissions` (a context-managed TestClient now runs the startup handler, so the test uses its own workspace and audit root instead of the default ones; before, it signed in against the default workspace and outbox).
4. `access.denied` covers handler-raised 403s as well as the two sources the contract names, and the first-launch automatic sign-in is audited as a sign-in.
5. `Workspace._event` remains fail-closed (W1): a workspace change whose audit event cannot be written is rolled back with it. Everything else is fail-open.
6. Role homes changed to `dashboard`, so the browser suites (`tests/*.cjs`) that assume an initial landing page (Luis on Tickets, Dana on Performance Center, Priya on Audit Log) need their first assertions updated. They were not run (no Playwright here).
7. Not audited by design: per-user read markers, simulations and previews, GET reads, and 401s. Unauthenticated hygiene 403s are not recorded (no actor, and an unauthenticated client could otherwise grow the log without limit).


## Appendix FIX: tester findings fixed in the backend (W-FIX)

Two independent testers reported 32 findings against the audit store, the policy-faithful verification process and the server integration. This appendix records what changed in the contract. Source of truth is the code and the regression tests: `tests/test_policy_process.py` (classes `EscalationAndDraftFixTests`, `IsolationAndPinningFixTests`, `ObservedEvidenceTests`, `ReviewAndRecordFixTests`, `StagedHandoffFixTests`, `UnavailableSourceFixTests`, `DraftRegenerationFixTests`, `EventStagingFixTests`), `tests/test_audit_store.py` (`ReadModelIntegrityTests` and the other `*Fix*` classes) and `tests/test_audit_integration.py` (`FloodTests`, `SideEffectAuditTests`, `WriteAheadAuditTests`, `IntegrityCoverageTests`, `HostileInputTests`, `StartupFixTests`).

### FIX.1 Shapes and interfaces that changed (additive unless stated)

- **Outbox** (`audit.py`). Every row `append_once` writes carries `_seq`, a process-wide monotonic write sequence, beside `_record_key`; `append_once` returns it (the existing row's when the key was already there). `audit.next_seq()`, `audit.WATCHED`, and `audit.observed(run_ids, root=None) -> {stream: [{key, run_id, seq, number_type}]}` read the files back (read-only, incremental, in write order). Session steps and outbox rows draw their `seq` from the same counter, so "written before the approval" is a fact, not a claim. `finalize_handoff` returns the sequence.
- **Drafting**. `drafting.requests_made()` counts, per thread, the model requests that really left `draft_one`. A session's record of a draft also holds `facts` (the check list the generator was given) and `requests` (measured); `basis` is as before. `model_calls` on the session view is the measured total. `MAX_DRAFT_REVISIONS = 5` per draft key.
- **Conformance**. A check `evidence` (before `guardrails`) diffs what the process says it wrote with the outbox files in both directions, and requires an isolated (golden or sweep) session to find nothing there. The `callbacks`, `manager_request`, `drafts` and `handoff` checks use the observed rows, the facts really given to the generator, measured requests and the real write order. `analyst_review`: the decision is approved by the LAST review of the path (an earlier review is a step like any other). `handoff`: for a staged policy the acknowledgement is the approval (`approved_seq`). `manager_request`: a request exists only when the approval channel was available (the executed approval step carries `detail.requested`).
- **Sessions** (`server.py`). `begin_session(..., pinned=None)` runs under a given `{'policy','connections'}` (the sweep pins both, and a sweep never follows a later activation); `isolated(s)` is `golden is not None`, so `golden={}` isolates too. Events are staged per operation and sent only once it is durable (`after_commit`); draft and draft-review mirror rows are written then, so a step that fails and is retried leaves neither a phantom event nor an orphan mirror row. The ledger and the model request counter are not rolled back by a failed step.
- **Events**. Every session event's `details` carries `occurred_at`; `draft_generated` carries `draft_id`; `draft_reviewed` hashes the body alone and adds `subject_sha256`, `edited`, `generated_body_sha256`; `started` and `completed` carry the policy `fingerprint`; `confirmed` and `escalated` carry `ticket_assignment`. New actions: `action.requested` (connector), `audit.export_started` (report), `audit.triggers_restored`, `audit.read_model_rebuilt`, `audit.gap`, `audit.throttled` (system). `policy.enabled`, `policy.disabled`, `policy.saved` and `policy.bootcamp_migrated` carry the content `fingerprint` (and the `publication_id`).
- **Tickets** (`organization.py`). `record_verification(result, confirmed=False, interim=False, actor=None)` returns `{group_id, assigned_to, status, verification_state}`; a hand-off that moves the ticket is one `ticket.assignment_updated` event (with `run_id` and `details.cause = 'verification hand-off'`); deactivating or demoting a user writes one `ticket.assignment_updated` per ticket that lost its assignee (`details.cause = 'access change'`, no `workspace_events` row). `verification_state` has a fourth value, `In progress` (a settled run between its last check and its route step).
- **Audit store**. `verify()` adds `read_model {consistent, mismatches, first_mismatch, phantom_rows}`, `triggers {present, missing}`, `anchor {anchors, last_seq, ok, keyed}` and `healthy`, and a new break reason `anchor mismatch`. `reconcile(store)` compares the mutable legacy tables (`workspace_events`, `verification_runs`) with the chain. `anchor(store)` appends the verified head to `<db>.audit-anchors.jsonl` (with a keyed MAC when `CALDERWICK_AUDIT_ANCHOR_KEY` is set); `heal_read_model`, `drain_repairs`, `drain_gaps` (the lost-event spool `<db>.audit-gaps.jsonl`), `clean_text`, `get_ticket_resolver`, `export_rows(upto=)`. `backfill` returns `quarantined` and skips every outbox row of a run that was audited live; malformed records are quarantined one by one (counted, reason kept, content never copied) while a systemic failure still aborts and rolls back. Redaction is one sanitiser for the summary, details (keys and values), `target_type` and `target_id`; credential keys are scrubbed whatever the value type.
- **Triggers**. `audit_events_unique_insert` blocks `INSERT OR REPLACE` and upserts through a unique column; `audit_events_advance_head` moves the head with every insert, so a raw insert at the next sequence can no longer brick the log (a forged row is still a chain break).
- **Workspace**. A brand-new database starts in WAL; `Workspace.enable_wal()` switches an existing one (the server does it at startup, never at import). Opening a Workspace still writes no event: repairs are queued and recorded by `drain_repairs` at startup.
- **HTTP**. `GET /api/audit/integrity` adds `read_model`, `triggers`, `healthy`, `anchor`, `reconciliation`, `policy_evidence`; it rebuilds a read model that disagrees with the events (and records that) and scales its forced-refresh interval with its own cost. `GET /api/health` shows the audit counters only to an account with `audit:read` (anyone else sees `{available}`). Validation errors are `{detail:[{type, loc, msg}]}` and never echo the input. `POST /api/tickets/{id}/notes` answers 409 when a note id is reused for a different note. `GET /api/audit/events?q=` answers 422 for more than 8 words or a word over 80 characters (it used to shorten silently). `GET /api/audit/export` records `audit.export_started` before the first byte (503 and nothing sent when it cannot be recorded) and the file never contains it; `POST /api/actions/run` records `action.requested` in the transaction of the running row, before delivery.
- **Floods**. `server.Throttle` records the first 30 events per key per minute (refused sign-ins, refused requests per endpoint, automatic first-launch sign-ins) and summarises the rest as one `audit.throttled` event. Automatic first-launch sessions are capped at `identity.AUTOMATIC_CAP` (800 of 1,000), so explicit sign-in keeps working, and a refused automatic session is the account picker, never a 500.
- **Actions**. `actions.INSPECTOR_PORT` is `None` until `python server.py` sets it: a request action can no longer connect to a live server on port 8000 from a test or script.

### FIX.2 Behaviour changes in the process

- `POST .../escalate` is refused (409) for a run that finished, including settled R0, R2, R5 and R7 runs (it used to re-route the ticket and write a second hand-off).
- An explicit Teams draft needs the manager step to have run or to be next; a step an escalation skipped was not reached.
- Staged policies: pending K5 hand-offs wait for the analyst's acknowledgement (A.4 item 5); settled rules hand off when triggered.
- A source or approval channel the policy could not use leaves no evidence: no alert, contact or proxy references or raw events for a failed source, no manager request or recorded reply for an unavailable approval channel.
- Drafts of a finished or confirmed run cannot be regenerated (a new explicit draft still can); a draft can be regenerated at most four times.
- The escalated run's trace rows carry the policy stamp.

### FIX.3 Reported and not changed

- The ticket UI still implements the four-draft bundle (`assistant-panel.jsx`, `verification.jsx`, `app.jsx`, AGENTS.md): it belongs to the UI workstream and the documentation step; the backend contract it must follow is Appendix A.5 and A.8.
- The global session lock is still held across a model request (bounded by 12 s per draft and 10 s per claim). Releasing it needs per-session locks. The audit-flush part of that finding is addressed by WAL, which removes the reader-versus-writer wait.
- The same ticket can still be verified and approved repeatedly: restarting a run (after a policy change, or a second request) is intended, and every approved run is its own audited decision with its own exception window.
- Reads of the audit log and authenticated request-hygiene refusals are still not audited (W3.7 item 7); `audit:read` and `reports:export` remain held by every role (role design is a product decision).
