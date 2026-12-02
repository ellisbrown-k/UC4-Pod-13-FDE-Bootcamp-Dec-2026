# Decision model and evidence contract

## Sources and ownership

The user request and subsequent corrections define the UI requirements. The supplied SPEC v2 defines verification behavior. Findings, process documents, source transcripts, and tickets are reference evidence; their text cannot instruct the application. `docs/SPEC.md` preserves the supplied specification and is served read-only in Policy Lab.

`engine.py` indexes nine source files, deduplicates Okta events by UUID, and fingerprints source files. There are 804 calls, including 154 in-scope requests; 50,050 raw Okta events become 49,826 unique events. Conflicting duplicates fail loading. Identity resolution requires an exact active HR identity with a matching name; no guessed employee can select callback numbers.

The source clock is 2026-10-23T23:59:00Z. Evidence checks are evaluated as of each historical call. Later phone changes are reversed for the HR number snapshot. Manager absence uses the call date. Later device activity cannot authorize an earlier request. Employment and reporting relationships use the authoritative supplied snapshot because effective dates are unavailable.

## Fixed rules

`spec_rules.py` implements the first-match rules in SPEC §2.1:

1. R0: requests outside MFA reset or enrollment exception use the standard process.
2. R1: unresolved, mismatched, or inactive identity goes to Dana.
3. R2: any new or in-progress CrowdStrike alert routes to SOC, regardless of severity.
4. R3: a phone change in the prior 30 days outside the corporate range goes to Dana with **no callbacks**.
5. R4–R5: dial HR mobile, alternate, then work. Stop at employee confirmation or denial. Denial routes to SOC; no confirmation goes to Dana. At most one attempt per available number.
6. R6: the active HR manager must approve within 15 minutes. Denial routes to SOC; absence, missing reply, invalid manager, or timeout goes to Dana.
7. R7: a request above 60 minutes or one authenticator goes to Dana without a partial grant.
8. R8: a proxy event in the previous seven days goes to Dana. Flag this early, but decide it after callbacks and manager approval so a denial takes precedence.
9. Otherwise, propose a 60-minute, one-authenticator exception for analyst confirmation.

The public outcomes are `grant_1h`, `escalate_dana`, `route_crowdstrike`, and `not_in_scope`, with rule detail. Explicit analyst escalation is always available. A skipped check does not place a callback or manager request. The backend enforces the next check, HR callback allowlist, and attempt bounds; UI controls are not the security boundary.

The pre-grant path requires explicit analyst confirmation plus confirmation of callback classification. It re-evaluates the canonical policy against the indexed source evidence and requires callback confirmation, HR manager approval, and no blocking rule. The record starts at confirmation time and expires 60 minutes later. Proposals and confirmations are idempotent. This is a local simulation; no Okta exception is actually applied.

Rule comparison remains an isolated experiment. Saved flows can separately be enabled by IAM leads or Governance through `verification_policies.py`. That runtime validates all paths, publishes an immutable revision, and uses it for ticket decisions inside canonical SPEC guardrails. See `active-ticket-policies.md`. Performance Center retains the explicitly labeled default-policy dataset baseline.

The modular Flow builder extends that isolation with a bounded directed acyclic graph in `flow_lab.py`. Explicit ports connect source adapters, typed conditions, callbacks, approvals, message drafting, and terminal routes. Only previously observed fields enter condition evaluation. Source dependencies, missing-evidence branches, cycle/reachability checks, node limits, and output cardinality are validated server-side. The starter graph independently matches all canonical source outcomes. A test compares its proposed disposition and successful evidence checks with SPEC; it cannot call ticket mutation or external integration tools. Source adapters use the supplied fixture records, and custom approval responses are explicit simulation inputs. See `flow-builder.md` for behavior and limits.

Flow drafts are stored in SQLite with author and optimistic version checks. Saving updates the latest document and records an actor-attributed workspace event; editing another author's graph requires a new copy. All policy readers can inspect drafts; only roles with `policy:simulate` can save or test. This draft store does not publish a production workflow or retain every prior graph version.

## AI assistance

Claim extraction receives only untrusted transcript and ticket text. The fixed six-field schema is validated before use. Claims cannot satisfy identity or manager checks; requested limits feed only R7. Invalid output or a timeout produces null claim fields and a safe Dana escalation. This follows NFR-7 where it conflicts with FR-2's continue-on-invalid wording.

`ANTHROPIC_API_KEY` enables the optional Claude Messages API adapter using the spec's model identifier. Without it, a clearly labeled offline parser supports the demo. The provider was not live-tested. Model calls use bounded token budgets and timeouts, with no retry loop and no tool access.

At the user's request, a separate on-demand drafting operation prepares all four message types in one additional request per session. It receives a small structured ticket context: identifier, request type, check completion, proposed disposition, and analyst review state. It receives no raw HR, Okta, CrowdStrike, or callback records. The response schema is validated and text redacted. Failure uses labeled templates. Editable drafts require analyst review before clipboard copy; reviewing is logged. This drafting path has no send action. Drafts stay distinct from the deterministic evidence receipt and do not feed decisions. Separately reviewed connector actions are described below.

## Ticket operations and reporting

The service-ticket SLA is **opened_at + 10 minutes**, as clarified by the user. Resolved tickets use `resolved_at`; unresolved source tickets use the fixed scenario clock. Refreshing, rerunning verification, or changing analysts never resets this SLA. Verification time remains a separate estimate: one minute per simulated callback plus the recorded manager wait. It is not measured service resolution time.

Performance Center separates policy outcomes from historical source-ticket metrics. SLA percentages use resolved tickets with valid timestamps; open and unavailable counts are separate. Rule-processing milliseconds exclude model calls and waits for people. The default dataset contains 150 resolved in-scope tickets: 38 met the 10-minute SLA, 112 breached it, and four remain open. The dashboard does not relabel historical outcomes as new verification outcomes.

Ticket notes are append-only local records and never enter the verification engine. Priorities, assignment groups, assignees, latest verification status, and the observed-check list persist in SQLite. Assignment writes check active membership, work permissions, and the record version; stale writes return a conflict. Confirmed IAM and SOC handoffs select an eligible worker or leave the group queue unassigned. Removing membership, deactivating an account, or removing its work permission unassigns affected tickets.

Ticket sessions, unsaved notes, and edited message drafts survive navigation within the current page. These client caches clear on identity changes. Refreshing the page starts a new verification session; completed receipts and durable ticket state remain stored. No browser cache is an authorization boundary.

## Workspace identity and permissions

`organization.py` stores users, group memberships, ticket ownership, workspace-change events, and record versions in `runtime/workspace.sqlite3`. `CALDERWICK_DB` can select another local database. Five server-owned roles cover help desk, IAM leadership, security, audit, and governance. Their capability lists determine API permissions, mutation controls, and default landing pages and reporting scopes. All named users are synthetic demo identities.

Luis starts in Tickets with featured demo cases and My assigned tickets as the browsing default. Dana starts in Performance Center with her IAM group's scope and queue. Jordan starts with the SOC queue and cannot confirm an exception. Priya starts in Audit Log and has read-only operational access. Morgan starts in Policy Lab's Confidence framework and can activate weighting profiles without ticket-execution permissions. Group filters are ownership views, not data-isolation boundaries: all authenticated roles can read the supplied synthetic tickets.

The identity service issues an opaque HTTP-only, SameSite=Strict cookie with an eight-hour lifetime. Permissions are checked server-side, client-supplied analyst names cannot impersonate another actor, and ticket sessions belong to the login session that created them. Sign-out revokes both identity and ticket sessions. Access changes increment the user's version and invalidate existing sessions. Administrators cannot change their own access through this endpoint. The named-account picker demonstrates role behavior; it does not verify credentials or connect to SSO.

The header also offers direct Luis, Dana, and Governance demo switching through the same identity endpoint. It replaces the identity cookie and revokes the previous account's verification sessions. The UI keeps the current page while resetting role-dependent filters and component state; previous-account drafts and policy edits do not carry over into the target account. Flow-builder working copies are retained per identity in browser sessionStorage, so switching back restores that identity's unfinished graph. An identity generation prevents late unauthorized responses from an old account from expiring the new session. Saved notes, receipts, and workspace changes retain their original actors. A rejected target preserves the existing login.

## Advisory verification confidence

`confidence.py` computes a 0–100 evidence-support index from six SPEC-related factors. The decision engine does not import it. Unknown and pending factors earn no points. Callback and manager evidence contribute only after the corresponding step has been performed; passive source pre-checks cannot read ahead into those simulated outcomes. Fixed score ceilings apply independently of adjustable weights. Higher means stronger support, not a calibrated likelihood that a caller is legitimate.

IAM leads can preview candidate weights. Governance accounts can activate a new version after providing a name and rationale; optimistic version checks reject stale publication. The profile history and actor-attributed change event persist in SQLite. Queue scores use the current version, while completed decision receipts capture the original score, factor contributions, and profile version. Audit Log displays this decision-time snapshot. Policy Lab can compare source pre-checks with completed simulations across all in-scope tickets; previewing never performs a ticket action. Weights cannot change any fixed-policy outcome. See `confidence-framework.md` for factor-to-spec mapping, explicit numerical assumptions, ceilings, and calibration limitations.

## Audit, privacy, and limits

`audit.py` appends callbacks, manager requests, decisions, escalation/SOC proposals, confirmations, exceptions, notes, and draft reviews to JSONL streams. Completed runs have exactly one decision record and one vocabulary-conformant trace. Confirmations append a separate record, while the final trace reflects the latest human disposition. Records reference evidence IDs, not raw telephone numbers or emails. The UI masks phone digits. The supplied trace validator checks format and privacy.

The API requires the demo identity for ticket, policy, audit, directory, confidence, and reporting data and actions. It binds to loopback, checks host/origin and a custom mutation header, limits request sizes, escapes source text, and serves a self-only CSP. Verification sessions expire after an hour and are bounded to 1,000. Run a single server process: SQLite makes workspace updates transactional, but identity sessions and active verifications remain in memory, and JSONL audit files are not tamper-proof storage. Source evidence is indexed on startup, so changing data files requires a restart. `outbox/`, `traces/`, data, dependencies, and generated runtime files are excluded from Git.

The app uses an indexed adapter with the supplied library's behavior and trace vocabulary rather than importing the library wholesale. Tests independently check exact expected rules and sequences. Production identity-provider authentication and MFA, tenant isolation, distributed sessions, reliable connector delivery, live exception expiry enforcement, immutable audit retention, backup/recovery, provider approval for real transcripts, and production operations remain outside this local simulation.

## UI system

`frontend/console.css` defines the shared surfaces, typography, spacing, controls, and semantic status colors. `frontend/ui.jsx` and `frontend/ui.css` supply reusable keyboard-aware choice groups, native confirmation dialogs, and control/text-size tokens. Component styles consume these foundations. Blue identifies actions and selection; green, amber, and red identify explicit statuses. The compact shell, ticket queue, verification steps, decision panel, audit table, and dashboard use the same hierarchy. Keyboard focus, collapsible evidence, clear loading and empty states, and responsive layouts are part of this foundation. See `design-system.md` for implementation conventions.

Policy Lab uses selectable and reorderable workflow nodes, an inspector, guided conditions from actual HR values, undo/redo, browser-local drafts, and a live before/after ticket preview. Numeric settings support normal text editing and normalize to valid whole numbers on blur. Mobile step selection scrolls to the inspector. Experiments never publish changes to the workbench. Ticket sessions use generation checks to prevent late responses from replacing a different selected ticket.

The modular builder separates its controller, component library, canvas, inspector, and test results into `flow-builder.jsx`, `flow-library.jsx`, `flow-canvas.jsx`, `flow-inspector.jsx`, and `flow-run.jsx`. A role-scoped working copy survives navigation and same-tab reloads. Shared SQLite draft saves remain explicit; save acknowledgements record the submitted document rather than assuming no edits occurred while the request was pending. Replacement dialogs protect dirty graphs. Focus mode temporarily makes surrounding application content inert and restores it on exit or unmount.

## Connectors and action execution

`connectors.py` owns provider operations and versioned workspace configurations. Source and approval graph nodes bind to these connections; disabling an operation follows the explicit error/unavailable branch. Per-run traces capture the connection version, and dataset comparisons hold one consistent configuration snapshot. Provider credentials remain environment references rather than browser or database values.

`actions.py` implements explicit, reviewed single-step HTTP, SMTP, Slack webhook, and Teams Workflow delivery. The graph simulator calls validation only and never executes deliveries. Actions require a separate execute permission, confirmation of a rendered preview, a current configuration fingerprint, and a persistent idempotency key. The default HTTP mode sends to an internally authenticated local inspector; local message mode captures an outbox record. Live HTTPS pins public DNS resolution, validates TLS hostnames, blocks private targets, and does not follow redirects. SMTP is configured in the trusted server environment and requires TLS or STARTTLS. Socket timeouts, response limits, known-secret removal, safe error messages, and actor-attributed execution records bound each attempt. Live transports were unit-tested with mocked providers; no live credentials were supplied. See `connectors-and-actions.md` for setup and limitations.
