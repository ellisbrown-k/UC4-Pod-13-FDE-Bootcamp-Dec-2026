# Scope: the one journey, and the not-in-this-version list

## The one journey (runs end to end)

Before the help desk resets MFA or grants an enrollment exception: intake and scope (R0) → claim extraction → HR identity resolution (R1) → open CrowdStrike alert check (R2) → recent Okta proxy-activity flag (R8) → HR contact-change gate (R3) → sequential HR-only callback, mobile → alternate → work (R4/R5) → Teams manager approval (R6) → first-match rule evaluation (R7/R8) → analyst post-check approval of a drafted 60-minute, one-authenticator grant, a K5 escalation/route label, or Dana's video verification / CrowdStrike SOC investigation outside the system → decision logged.

154 of 804 supplied calls are in scope (`enrollment_exception` + `mfa_reset`); everything else is `not_in_scope` and goes to the standard ServiceNow process unchanged.

## Not-in-this-version list

Carried forward from `AGENTS.md` §13 ("Known limitations and sensible next work") and the design starter's Decide-as-a-pod section — these are explicit boundaries, not unfinished promises:

- No production SSO/MFA, tenant isolation, credential vault/OAuth registration, immutable audit service, distributed session store, or deployment pipeline.
- PeopleSoft/CrowdStrike/Okta reads and HR/manager/callback evidence use the supplied demo snapshots/simulators, not live vendor integrations. Live message delivery (when configured) does not imply live manager-approval collection.
- No background/resumable graph execution, publication, schedule/wait engine, delivery reconciliation, automatic retries, subflows, or flow migrations.
- Reviewed single actions (HTTP/email/Slack/Teams) run independently; a successful action does not resume or drive downstream graph nodes.
- Flow draft storage keeps the latest graph only, not full version history (confidence profile activations do retain history).
- One workspace connection per connector type; multiple named instances per provider are not implemented.
- Score weights/caps are transparent, documented assumptions — not a trained or calibrated fraud model.
- No formal user study, independent security audit, production load test, or full accessibility certification has been completed.
- Live LLM and real SMTP/Slack/Teams/vendor behavior have not been exercised with real credentials (`ANTHROPIC_API_KEY` and connector secrets are unset in this environment).
- Recommended-but-not-built action types: update ticket/add internal note, assign to user/group, wait-until-deadline/escalate, create follow-up task.

See [07-handoff.md](07-handoff.md) §6 for which of these move to a 30-day hardening backlog.
