# Enabled ticket verification policies

The December 1 bootcamp design is preserved in [12-01-2026-design-starter.md](12-01-2026-design-starter.md). The user's instruction to run tickets under the active flow supersedes the earlier simulation-only policy builder boundary.

## Saved policies and activation

- **12-01-2026 Verification Exception Policy** is initially enabled. It runs deterministic source checks and the local HR callback / Teams reply simulators, then prepares inline drafts. Grants and K5 classifications require post-check analyst approval. R0, R2, R5, and R7 can record their disposition without that extra review. No real identity exception or vendor delivery occurs.
- **11-30-2026 Verification Exception Policy** retains the former baseline's draft identity and staged interaction mode. The discovered baseline had two broken connections; recovery restored the starter routes and preserved the prior graph in `ticket_policy_recoveries` before incrementing its version.
- IAM leads and Governance have `policy:activate`. The **Enabled** switch activates a validated, saved revision. Only one policy is enabled. Turning it off pauses ticket verification until a policy is enabled; browsing tickets remains available.
- Saving edits does not alter the enabled publication. **Apply vN** explicitly publishes a newer saved revision. Dirty editor content must be saved first. Stale activation revisions and stale saved versions are rejected.
- Re-enabling an earlier policy supports rollback. Completed receipts retain their exact publication. An unfinished or unconfirmed session cannot continue after the activation revision changes; it must restart.

## Execution and guardrails

`verification_policies.py` compiles the enabled graph before publication and ticket evaluation. It checks all paths, required operation ordering, first-stop destinations, callback prerequisites, HR manager approval, limits, proxy routing, and post-check review/record nodes. Source dependencies and connection availability also apply at execution. Conditions may impose stronger requirements, such as a shorter manager response limit. Runtime graph results determine ticket dispositions within mandatory SPEC safeguards.

Ticket policies accept deterministic source, condition, callback, HR-manager approval, draft, review, record, and route components. Arbitrary agent, network, email, and chat components remain separately reviewed actions; graphs containing them cannot become ticket verification policies. Named/group approval experiments remain available for testing, but cannot replace the mandatory HR manager.

The canonical SPEC is independently rechecked before any grant proposal is confirmed. A confidence score never authorizes an outcome. High-risk stop destinations cannot be redirected into a grant. Source failures stop safely, do not produce later callbacks or manager requests, and require post-check review.

`ticket_policy_publications` stores immutable publication documents and fingerprints. `ticket_policy_state` stores the current publication and optimistic activation revision. `verification_runs` is the durable SQLite decision record; it is committed before confirmation side effects or handoff mirrors. Pending K5 routes do not enter the escalation/SOC outboxes until authenticated approval. Confirmations are idempotent; mirror recovery reuses the original committed exception window. Audit Log reads committed records even if a JSONL mirror failed.

The policy migration is one-time and preserves subsequent user enablement across restarts. Working-copy browser recovery and author-owned shared saves retain their existing semantics.

## Ticket fields and read state

Tickets store source-created time, subject, request type, requester, source status, source resolution time, and SLA due time alongside assignee, assignment group, priority, verification status, and last policy publication. Source timestamps retain their historical meaning. Source resolution and new local verification are separate fields. Seeding missing metadata does not overwrite assignments or priorities.

`ticket_reads` stores a seen ticket version per account. Opening a ticket marks that version read; later version changes make it unread again. Mark unread resets the seen version to zero. Refresh queue and browser focus refresh ownership, ticket versions, and personal read state. The blue dot means unread or updated since that account last viewed the ticket; it does not claim a historical source ticket arrived today.

## Verification

- `tests/test_verification_policies.py`: publication concurrency, permissions, migration/recovery, actual policy-dependent outcomes, stale-run refusal, rollback, disabled sources, K5 handoff deferral, atomic record failure, retry recovery, all 154 canonical outcomes, ticket fields, and personal read-state persistence.
- `tests/active-policies.cjs`: list/editor switches, active ticket execution, drafts, confirmation, policy rollback/pause, flow ticket fields, and responsive layouts.
- `tests/enterprise-polish.cjs`: durable unread state, unread filter, queue refresh, neutral theme, lazy/cached comparison, and local cached-navigation timings.
- `tests/service-desk-ux.cjs`: 42 page/viewport combinations, search and keyboard behavior, scoped queues, recovery, role limits, and verification controls.
