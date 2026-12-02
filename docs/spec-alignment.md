# SPEC v2 implementation alignment

The reference is `docs/SPEC.md` (2026-11-30). Subsequent user requests deliberately change presentation and add low-risk drafting, role-based workspaces, source-specific evidence views, and advisory confidence scoring. The supplied spec remains unchanged in the Policy Lab reader.

| Requirements | Implementation and evidence |
|---|---|
| FR-1, FR-3–FR-10 | Canonical first-match rules in `spec_rules.py`; active identity, all open alerts, 30-day contact check, seven-day proxy flag, bounded HR callbacks and manager approval. Exact rules and step order pass 20 golden + 5 additional cases. |
| FR-2 | Six-field claim schema in `claims.py`; optional Claude adapter. The demo currently uses its labeled offline parser. Live provider behavior is not verified. |
| FR-11 | Server-side pre-grant recheck, explicit analyst and callback confirmations, 60-minute/one-authenticator proposal, confirmation-time expiry; idempotency tests. |
| FR-12–FR-14 | Escalation/SOC proposals, fixed caller scripts, evidence references, and decision outbox in `audit.py`; searchable Audit Log. |
| FR-15 | Ticket, claim, evidence checks, step owners, next action, caller script, masked numbers, and decision panel. The user changed the prominent SLA to ten minutes from ticket opening. |
| FR-16, NFR-5 | Vocabulary-conformant per-run JSONL; default export contains 179 traces. Decision records are append-only; confirmations are separate. |
| NFR-1–NFR-4, NFR-7 | The SPEC verification path has no live action tools; it retains schema validation, the HR allowlist, bounded attempts/model calls, privacy filtering, safe failure handling, and injection fixtures. Separately reviewed delivery actions are a later user-requested extension, outside the SPEC decision path. |
| NFR-6 | Indexed Okta records and measured local rule-processing time. Callback duration is estimated; model latency and real end-to-end performance are unverified. |
| NFR-8 | Completed supplied-template scorecard in `09-owasp-scorecard.csv`, with gaps explicitly recorded. This is an implementation self-assessment, not an independent security audit. |

## Clarifications and deliberate differences

- **Presentation:** Tickets, Policy Lab, Connectors, Audit Log, Performance Center, and People & access. The process replay and marketing slogans were removed. Statistics and validation exports live in Performance Center; Policy Lab embeds the full reference specification. Verification disclosures show source-specific records and timing checks instead of relying on raw JSON alone.
- **Ticket SLA:** `opened_at + 10 minutes`, stopped at source resolution. It does not measure page-open time. This is separate from the spec's under-15-minute verification target and manager timeout.
- **Drafting:** the user explicitly added Teams and handoff drafting. A session may make one claim-extraction request plus one optional cached draft-bundle request. This extends the original one-model-call limit, while retaining hard per-operation bounds. Generated drafts cannot become evidence or authorize actions.
- **Invalid extraction:** FR-2/AC-2b says null fields and continue; NFR-7 says model errors must escalate. The implementation uses null fields and escalates to Dana, preventing an invalid extraction from enabling a grant.
- **Adapter:** the implementation uses indexed source reads and stronger server-side enforcement instead of directly importing the starter library. Reference code and the source trace checker are preserved in `reference/`.
- **Confidence:** a 0–100 advisory evidence index maps six factors to FR-3–FR-8 and R1–R8. Weights, bands, and ceilings are explicit product assumptions, not spec requirements or trained probabilities. Governance can activate versioned weights; IAM can experiment. The fixed policy, callback allowlist, manager check, and human confirmation remain independent. See `confidence-framework.md`.
- **Flow authoring:** the requested modular builder simulates source calls, conditions, explicit branches, human approvals, message drafts, and routing. Its reference graph matches all 154 canonical outcomes. Custom graphs remain isolated from ticket execution; missing controls and unsafe review routes are surfaced in tests. PeopleSoft and other source blocks use supplied records, with no live connector calls. See `flow-builder.md`.
- **Connector actions:** the later user request adds configurable connectors and explicitly reviewed single-step HTTP, email, and Slack/Teams delivery. Source reads and approval evidence remain simulated; graph tests never send. These actions do not publish policy, modify SPEC rules, or automatically grant an exception. See `connectors-and-actions.md` for the extension and its live-delivery setup.
- **Verification:** 90 backend/API/identity/adapter/access/confidence/flow/connector/action tests pass. Browser checks cover ticket operations, source disclosures, graph authoring and tests, connector configuration, local HTTP requests, message captures, embedded spec, role defaults, direct demo switching, governance controls, exports, and responsive layouts. Default policy produces 138 grant candidates, 10 Dana escalations, and six SOC routes, matching all 154 specified reference outcomes.

## Identity and design additions

Luis Ortega is the preselected local demo analyst, with a server-owned session and enforced role permissions. Dana's IAM leadership account defaults to group reporting; security, auditor, and governance accounts have distinct capabilities and landing pages. Memberships, assignments, priorities, and access changes persist locally with version checks. Access changes revoke existing sessions and unassign ineligible users. Analyst spoofing, cross-login ticket access, sign-out invalidation, role changes, and unauthorized actions are covered by tests. The account picker is not a production SSO connection, and queue filters do not imply tenant or record-level isolation.

Policy Lab supports selectable steps, drag/arrow reordering, guided conditions, undo/redo, local draft save/load, and live ticket comparisons. These workflow experiments remain isolated. The separate confidence-profile activation affects advisory scoring only and preserves the original decision-time profile in receipts. Shared design tokens govern dark surfaces, typography, spacing, interaction states, and status colors.

The scorecard preserves the supplied starter taxonomy. Scores mean Tested locally, Partial, or Not applicable; none implies independent certification.

## Remaining boundaries

No provider key is configured. Provider model availability, live extraction, and live drafting have not been tested; mocked adapter tests cover one-call behavior and fallback. Real IAM grants, live approval collection, telephony, CrowdStrike reads, and production deployment remain outside the SPEC demonstration. The later user-requested HTTP/SMTP/webhook delivery extension is separately reviewed and permissioned; live accounts have not been exercised. Retention policy and operational access controls require the stakeholder decisions identified in the supplied spec.
