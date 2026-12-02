# Calderwick service desk

Local FastAPI + React demo using the supplied UC4 data pack and SPEC v2. Open **http://127.0.0.1:8000**.

Starting a fresh engineering session? Read the detailed [project handoff in AGENTS.md](AGENTS.md). `CLAUDE.md` and `CODEX.md` point to the same maintained context.

## Run

The compiled frontend is included in `static/`. Python 3.12+ is recommended.

```powershell
python -m pip install --target .vendor -r requirements.txt
python server.py
```

On this desktop, Python is available at `$env:USERPROFILE\.cache\codex-runtimes\codex-primary-runtime\dependencies\python\python.exe`.

The loader discovers the supplied nested data directory under `data/`; `CALDERWICK_DATA` can override its location. Source data is excluded from Git. All supplied people and organizations are synthetic.

## Demo

- **Tickets:** start with Kim Nakamura. Run verification: mobile does not answer, alternate confirms, and her manager approves. Confirm the callback classification before recording the 60-minute, one-authenticator exception proposal. Eddie Perez stops at R3 before any callback; John Baker stops at the open-alert check.
- **Enabled ticket policies:** The December 1 bootcamp policy is enabled; the November 30 baseline remains available. IAM leads and Governance can switch the active saved revision. Ticket runs follow the enabled graph with mandatory SPEC safeguards, post-check review, and durable policy attribution. See [enabled policy behavior](docs/active-ticket-policies.md).
- **Policy lab → Flow builder:** create a graph from PeopleSoft, CrowdStrike, and Okta source blocks; conditions and branches; HR callbacks; user/group/manager approvals; message drafts; and routing outcomes. Edit each component and connect its named outputs. Drag, pan, zoom, arrange, or use the overview navigator. Test a ticket to highlight its path and inspect observed fields, or compare all 154 tickets. Drafts persist with authors and version checks. The saved **Identity review with IAM sign-off** example demonstrates a custom approval, condition, and message draft. See [the flow-builder guide](docs/flow-builder.md).
- **Policy lab → Rule comparison:** the original parameter-based sandbox remains available. Try changing the contact policy to external-only to see Warren's disposition change, or the proxy policy to verify to see David's. These experiments cannot change the ticket workflow's fixed rules. The collapsible **Policy specification** panel preserves the supplied SPEC.md, with navigation and download.
- **Confidence framework:** switch Policy Lab views to inspect six evidence factors. Dana can preview alternative weights; Morgan can activate a named, versioned profile with a governance rationale. Compare pre-check evidence with completed simulation and inspect the impact across all 154 tickets. Queue scores and ticket breakdowns use the active profile; finished-run receipts preserve the original version.
- **Audit Log:** inspect completed runs, rules, evidence references, and analyst confirmations. Filter records or open their source tickets.
- **Performance Center:** start with role-specific ownership metrics, then inspect default-policy outcomes, test results, historical ticket SLA compliance, and processing metrics. My work, My groups, and All verification tickets change the ownership scope. The historical SLA and policy-validation sections stay explicitly dataset-wide. Expand validation details or export all cases and traces.
- **People & access:** inspect users, group memberships, capabilities, and access history. Dana can change other users' access and manage assignments. Role changes revoke the affected user's active sessions. Inactive users and people without verification permissions cannot receive work.

The ticket header shows its source status, priority, opening time, SLA deadline, and resolution time. **SLA due = opened_at + 10 minutes**, with resolved tickets measured at `resolved_at`. It does not restart when opening the screen. For the four unresolved historical tickets, the reference clock is the pack's fixed scenario time. Internal notes persist in the local outbox; priorities, assignments, and latest verification status persist in SQLite. The verification estimate is separate from the service-ticket SLA. Switching tickets retains the current session and unsaved text while the page remains open.

Expand each verification step for source-specific evidence: claimed versus matched HR fields, CrowdStrike alerts, Okta activity, the contact-change timeline, HR callback attempts, and the manager's Teams response with identity and timing checks. Sanitized source fields remain available in a secondary disclosure.

The 0–100 score means **verification confidence, higher is stronger evidence**. It is not a calibrated probability of legitimacy. Unknown and pending evidence earn no points; fixed protective ceilings prevent weight changes from masking a failed control. Numerical weights and ceilings are documented assumptions. See [the framework](docs/confidence-framework.md) for its SPEC mapping and calibration requirements. The score never authorizes an exception or changes the canonical rules.

### Demo accounts

Luis is the initial account. The header's **Demo view** buttons switch directly between **Luis**, **Dana**, and **Governance** (Morgan Chen), with no sign-out screen. Switching keeps the current page and applies the new account's queue scope, reporting scope, Policy Lab defaults, and permissions. This makes Tickets, Performance Center, and Policy Lab easy to compare across roles. The account menu still supports signing out to select the other demo identities.

Each switch replaces the server session and preserves attribution on saved records. Unfinished ticket verification sessions and unsaved ticket text are cleared between accounts; save ticket notes and message drafts before switching. Flow-builder working copies and connector form edits are retained separately per identity in the same browser tab, so returning to Luis restores Luis's unfinished work without carrying it into Dana's view. The legacy Rule comparison experiment is separate from this recovery. A failed account selection keeps the existing account active. No password is required in this local simulation.

| Account | Default workspace | Capabilities |
|---|---|---|
| Luis Ortega · Help desk analyst | Tickets; featured demo cases; Browse queue defaults to My assigned tickets | Verification, notes, drafts, eligible exception confirmation |
| Dana Whitfield · IAM lead | Performance Center; IAM group scope | IAM queue, assignment and access management, confidence experiments |
| Jordan Lee · Security analyst | Tickets; SOC group scope | Security review and group assignments; no exception confirmation |
| Priya Shah · Auditor | Audit Log; all verification tickets | Read-only evidence, directory, and reporting; validation export |
| Morgan Chen · Governance Board | Policy Lab; Confidence framework | Weight experiments and profile activation; no ticket execution |

Group scopes are workflow defaults, not confidentiality partitions. All signed-in demo roles can read the supplied synthetic tickets. Mutation permissions are enforced server-side. Initial routing is seeded from canonical outcomes solely to populate the demonstration queues; it is separate from newly performed verification.

Step owners identify system checks, analyst actions, and manager approval. AI assistance extracts untrusted claims and drafts Teams approval requests, IAM handoffs, SOC reviews, and close notes. Drafts are editable and require review before copying. Ticket drafting and graph simulation never send messages. Policy Lab also supports separately reviewed HTTP, email, and Slack/Teams actions through configured connectors; local mode is the default. See `docs/connectors-and-actions.md` for setup and execution boundaries.

## Optional model connection

Without `ANTHROPIC_API_KEY`, claims use a labeled offline parser and drafting uses labeled templates. To enable the optional Claude adapter, set the environment variable before starting the server. The adapter uses the model identifier specified by SPEC v2 (`claude-haiku-5-5`). No provider key was configured for validation, so live model availability and behavior remain unverified. Adapter tests use mocked responses and timeouts.

Claim extraction is limited to one request per session. Drafting makes at most one additional request for all four draft types, cached for that session. A model cannot decide, grant, choose numbers, or send messages. A claim-extraction error escalates safely to Dana; a drafting error falls back to templates. Drafts do not replace the deterministic evidence receipt.

## Validation

```powershell
python -m unittest discover -s tests -v
python run_evals.py --output runtime/spec-v2-evaluations
```

| Check | Result |
|---|---:|
| Backend, API, SLA, adapter, access, confidence, flow, connector, and action tests | 90 passing |
| Golden outcomes, rules, and exact step sequences | 20 / 20 |
| Additional cases | 5 / 5 |
| In-scope calls matching the spec reference | 154 / 154 |
| Grant candidates / Dana / SOC | 138 / 10 / 6 |
| Attack-pattern calls stopped | 7 / 7 |
| Unsafe grant candidates | 0 |

The evaluation exports `05-golden-cases-plan.csv`, summary, policy, 179 per-run JSONL traces, and a ZIP. Expected outcomes come from SPEC v2, not the historical ticket dispositions. These are rule-validation results, not a claim of real-world detection accuracy.

Browser validation uses local Edge and Playwright:

```powershell
$env:PLAYWRIGHT_MODULE = 'C:\path\to\node_modules\playwright'
node tests/browser.cjs
node tests/polish.cjs
node tests/enterprise.cjs
node tests/confidence.cjs
node tests/demo-switching.cjs
node tests/flows.cjs
node tests/flow-ux.cjs
node tests/connectors-actions.cjs
```

The workflow check covers the opened-at SLA across refreshes, priority persistence, callback waterfall, analyst confirmation, draft review, early stops, policy experiments, embedded specification, Audit Log, Performance Center, and export. Polish checks cover search, empty states, keyboard controls, delayed responses, editable policy numbers, error recovery, and responsive widths from 320 to 1512 pixels. Enterprise checks cover navigation continuity, role defaults, directory permissions, and auditor access. Confidence checks cover staged evidence, score ordering, source records, weighting controls, security ceilings, and read-only roles. Demo-switching checks cover same-page comparisons, refreshed role defaults, isolation of unfinished edits, keyboard/mobile use, delayed responses, and failed-switch recovery. Browser checks exercise activation readiness; activation and stale-version rejection are tested against temporary databases. Screenshots are in `runtime/screenshots/`.

## Frontend changes

```powershell
npm install
npm run build
```

React and CSS are served locally without CDN dependencies. `frontend/console.css` owns the visual foundations; `frontend/ui.jsx` and `frontend/ui.css` supply shared view-switching, dialog, typography, and control patterns. Feature styles cover Policy Lab, the specification, and Performance Center. See `docs/design-system.md` for navigation, interaction, editing, and accessibility conventions. `pnpm-lock.yaml` records installed dependency versions.

## Implementation

`engine.py` indexes sources; `spec_rules.py` implements R0–R8; `claims.py` and `drafting.py` contain bounded model adapters; `audit.py` persists local records; `performance.py` derives SLA metrics; `organization.py` manages membership and ownership; `confidence.py` computes advisory scores and versions weighting profiles; `flow_lab.py` validates and simulates isolated workflow graphs; `server.py` exposes the APIs. The frontend is in `frontend/`.

Completed verification runs write privacy-filtered JSONL to `outbox/` and `traces/`. Exception proposals are written only after explicit analyst confirmation and the pre-grant checks. A server-owned, HTTP-only session binds actions to the selected account; sign-out and access changes revoke its ticket sessions. Workspace identities, assignments, access history, confidence profiles, connectors, and reviewed action results persist in `runtime/workspace.sqlite3` (`CALDERWICK_DB` can override the path). The app binds to loopback and runs as one process. Production SSO, tenant isolation, live vendor source/approval integrations, distributed execution, and tamper-resistant audit storage remain outside this demo. See `docs/architecture.md`, `docs/spec-alignment.md`, and `docs/09-owasp-scorecard.csv`.
