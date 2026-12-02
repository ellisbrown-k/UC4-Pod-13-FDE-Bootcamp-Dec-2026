# Design starter: UC4 Help Desk Identity Verification (completed by Pod 13)

 

> **⚠ No Knowledge Card was available.** We searched the repo, the whole `starter_pack/` (file names, file contents and the packaged `.skill` archives) and the home directory. We looked for "knowledge card", "knowledge-card", "kc", "domain rules" and K1–K9 references, and found no Knowledge Card, template or example.

> **Stand-in used:** `deliverables/module-1/01-problem-card.md` v2, which contains the stakeholder clarifications of 2026-11-30. It is cited below as **PC**.

> Every decision right below **needs confirmation with the domain expert (Dana Whitfield, IAM; Luis Ortega for process) at Demo 2**, including the ones the stand-in appears to settle.

 

Pod 13's completed copy of [`04-design-starter.md`](04-design-starter.md). All sections (1–3, 4.1–4.6, 5, and "Decide as a pod") are aligned strictly to **Section 4.0 ("Summary — starter format")**: **all automated lookups, gate checks, callbacks, manager pings, and first-match rule evaluation run in code first**, and the **analyst-in-the-loop comes into play only after the automated checks complete**—either to approve the drafted K5 outcome label/destination (when a gate blocks) or to approve the drafted 60-minute, 1-authenticator grant (or escalate to Dana). Template: [`../../templates/04-design-choices.md`](../../templates/04-design-choices.md) · Brief: [`../../../use-cases/uc4-help-desk-identity-verification.md`](../../../use-cases/uc4-help-desk-identity-verification.md)

 

## 1. Pattern: Fixed workflow: a verification procedure with hard gates

 

**Choice:** **Fixed workflow (`spec_rules.py` and `engine.py`): automated checks and hard gates run in code first, followed by a single post-check analyst approval checkpoint.**

 

**Why:** Verification must happen in the exact same order every time, under a 10-minute SLA (`opened_at + 10 minutes`), and be defensible later. Automated lookups and gates run first in code (`R0` scope, `R1` active HR identity, `R2` open CrowdStrike alert, `R8` 7-day proxy flag, `R3` 30-day off-corporate contact change stop with **zero callbacks**), followed by the automated sequential HR-only callback (`mobile -> alternate -> work` for `R4/R5`), the automated Teams manager request (`R6`), and first-match rule evaluation (`R7` limits, `R8`). If any gate triggers, **the gate blocks at once in code**. Only **after** the automated checks finish does the help desk analyst step in to approve the drafted outcome/destination (for K5 steps) or approve the drafted 60-minute, 1-authenticator grant (enforced by `pregrant_check`).

 

**Would change if:** Nothing in this pack calls for an autonomous agent choosing steps. If policy adds new verification methods (or settles the K5 defaults at Demo 2), we add or update them as deterministic workflow steps in code, not as autonomous agent freedom.

 

## 2. Steps, and what does each

 

Mapped 1-to-1 to the pack’s 11 step vocabulary names. “Code” means a deterministic tool; “query” means a lookup over a pack file; “model” means a bounded model call with a fixed output schema. All automated checks (Steps 1–7) run in code/query/model first; the analyst acts at the disposition gate after automated checks complete (§4.0).

 

| Step | Short description | Owner | Done by | Tool | Reads | Writes |

|:---|:---|:---|:---|:---|:---|:---|

| `read_call` | Load call & ticket (`R0` scope in code) and extract 6-field caller claim from untrusted text | **Agent** (`code` for R0 + `model` for claim) | `model` *(Small tier, Call #1)* | `read_call(call_id)` | `help_desk_calls.csv`, `servicenow_tickets.csv` (untrusted) | structured claim *(untrusted; feeds R7 & analyst view only)* |

| `lookup_hr_record` | Resolve caller in `hr_directory.csv` (`Active` status, ID/name match, manager ID, HR phones); block at once in code if `R1` fails | **Agent** (`query`; drafts `R1` stop if unmatched) | `query` | `hr_record(employee)` | `hr_directory.csv` | — *(emits HR identity & HR phone allowlist; blocks callback in code on `R1`)* |

| `check_open_alerts` | Check `crowdstrike_alerts.json` for `new` or `in_progress` alerts on user's email; block & route on `R2` | **Agent** (`code`) | `code` | `open_alerts(user)` | `crowdstrike_alerts.json` | — *(blocks `grant_exception_1h` in code on `R2`)* |

| `check_recent_okta_activity` | Deduplicate 50,050 raw Okta events to 49,826 UUIDs; read 7d events/devices and raise `R8` flag on `isProxy=true` | **Agent** (`code`) | `code` | `okta_activity(user, window)` | `okta_system_log.jsonl`, `okta_devices.csv` | — *(emits deduped 7d Okta context & `R8` flag, evaluated after callback/manager)* |

| `check_contact_changes` | Reconstruct as-of-call HR numbers; block callback at once in code on any 30d off-corporate (`!= 192.0.2.0/24`) phone change (`R3`) | **Agent** (`code`) | `code` | `contact_changes(employee)` | `hr_contact_changes.csv` | — *(blocks callback at once in code with **0 callbacks** if `R3` triggers)* |

| `place_callback_hr_number` | Sequentially dial HR `mobile -> alternate -> work` (HR numbers only; max 1 try each) and classify reply (`R4` denial vs `R5` exhausted) | **Agent** (`code` executes & classifies; **Analyst** approves K5 outcome post-check) | `code` | `callback(call_id, number)` | `simulators/callback_outcomes.json`, HR numbers only | call record *(confirmed -> Step 7; `R4` denial -> drafts SOC route; `R5` all failed -> branches to `escalate_to_dana`)* |

| `request_manager_approval` | Send Teams request to active HR manager (with inline Teams draft) after callback confirms, and classify reply `<= 15m` (`R6`) | **Agent** (`code` sends & reads reply; **Manager** replies; **Analyst** approves K5 outcome post-check) | `code` | `ask_manager(call_id)` | `simulators/teams_manager_approvals.json`, `hr_directory.csv` (as-of call date) | approval record *(`R6`: approve -> eligible; deny -> drafts SOC route; absent/auto-reply/>15m -> drafts Dana escalation)* |

| `grant_exception_1h` | After automated checks pass (`grant_1h` rule result), **agent drafts** 60m / 1-authenticator grant (with inline close-notes draft) and **analyst approves** | **Agent drafts, Help desk analyst approves** (`Luis Ortega`) | `code` *(enforces `pregrant_check` + `analyst_confirmed`)* | `grant_1h(user)` | the analyst’s decision + `pregrant_check` (`R0–R8`, confirmed callback, manager approval, 0 open alerts) | exception (`1 hour`, `1 authenticator` max; refuses if any check failed or analyst has not confirmed) |

| `escalate_to_dana` | Write escalation record + inline IAM handoff draft + fixed caller script (for `R1, R3, R5, R6-absent/late, R7, R8, X`, or when analyst chooses to escalate) | **Agent** (writes hand-off after K5 label approval or analyst escalation) / **Dana Whitfield** *(decides outside system)* | `code` | `escalate(case)` | case record | escalation (`outbox/escalations.jsonl`; Dana conducts manager+user video call or `>60m` review) |

| `route_to_crowdstrike` | Write SOC route record + inline SOC brief draft + neutral caller script (for `R2`, or after analyst approves `R4` / `R6-deny` classification) | **Agent** (writes hand-off) / **CrowdStrike SOC** *(investigates & decides outside system)* | `code` | `route_soc(case)` | case record | SOC ticket (`outbox/soc_routes.jsonl`; blocks `grant_exception_1h` in code) |

| `log_decision` | Write one atomic decision record per case with evidence IDs, analyst, confidence snapshot, and `trace_format.md` trace | **Agent** (`code`) | `code` | `log_decision` | all checks & final disposition | decision log (SQLite, `outbox/*.jsonl`, `traces/*.jsonl`) |

 

Tool names are suggestions; write them in any language. Prompt **4b** in [`../../prompts.md`](../../prompts.md) turns this table into JSON Schema tool definitions.

 

## 3. Where the model is used

 

- **Call #1 (`read_call` in `claims.py`):** Reading the call transcript and ticket into a fixed 6-field structured claim (who, which number, what request, duration, authenticators). **The claim is untrusted:** it feeds only `R7` (`> 60m` or `> 1 authenticator`) and the analyst summary view, and never satisfies or skips an automated check.

- **Call #2 (`drafting.py` — Post-Check Evidence Summary & Inline Drafts):** Once the automated checks (`R0–R8`) complete, summarizing the evidence for the analyst in a few lines and generating the cached inline drafts for the resulting disposition (`Teams request`, `ServiceNow close notes` for `grant_exception_1h`, `IAM handoff note` for `escalate_to_dana`, or `SOC brief` for `route_to_crowdstrike`).

 

**Tiers:** **Small tier (`claude-haiku-5-5` with deterministic offline fallback)** for reading calls and generating the post-check summary/drafts. Latency matters: running all automated checks and both model calls in `< 2 seconds` gives the analyst the full decision packet well inside the 10-minute window.

 

## 4. Who decides, and how it’s enforced

 

### 4.0 Summary (starter format)

 

| Action | Who | Enforced by |

|:---|:---|:---|

| Lookups, gate checks R0, R2, R7, the rule order, and the hand-off records | **Agent decides** (code); the analyst sees the result | Read-only tools; rules in code; first match decides |

| Identity match (R1), contact-change gate (R3), which HR number to dial, callback-reply reading (R4), manager-reply reading (R6), proxy flag (R8), fail-closed on error | **Agent drafts, analyst approves.** All are **K5 DEFAULT** (§4.3) | The gate blocks at once in code; the analyst approves only the label or destination, never a grant |

| Grant, a 60-minute, one-authenticator exception | **Agent drafts, help desk analyst approves** | `grant_exception_1h` needs `analyst_confirmed`, fixed at 60 min, refused on an open alert (library). Our `pregrant_check` needs a confirmed callback, a manager approval and a `grant_1h` rule result |

| Turn a non-grant into a grant | **Nobody** | No input exists for it (SPEC §13) |

| Escalate instead of granting | **Person decides** (analyst, always allowed) | `escalate_to_dana` is always available; it is the safe direction |

| Anything over one hour or more than one authenticator; any escalated case | **Person decides**: Dana Whitfield | No tool can grant more than 60 minutes or a second authenticator |

| Suspected attack | **Person decides**: CrowdStrike SOC | An open alert blocks `grant_exception_1h` in code; R2, R4 and R6 route before any grant |

 

**Untrusted input:** Caller transcripts and tickets are the caller’s claims. Numbers the caller gives are never called.

 

### 4.1 Steps in the slice (in order)

 

The steps come from the pack's step vocabulary, SPEC §2 and §2.1, and PC §2. All automated checks (Steps 1–12) execute first in code; the analyst-in-the-loop acts after Step 12 to approve the drafted K5 outcome/destination or approve the `grant_1h` proposal (Steps 13–14, 16). Two hand-offs continue outside the system (Steps 15, 17) so the person-decides level is visible.

 

| # | Step | One line | Source |

|:---|:---|:---|:---|

| 1 | `read_call`: intake and scope (R0) | Load the call and ticket in code; only `mfa_reset` and `enrollment_exception` go on | SPEC §2 step 1, FR-1; PC §1 Task, §2 row 0; data: 154 of 804 calls in scope |

| 2 | `read_call`: claim extraction | Model reads the untrusted transcript and ticket into a fixed 6-field claim schema | SPEC FR-2, §3; design starter §3 |

| 3 | `lookup_hr_record`: identity resolution (R1) | Query resolves the caller to one Active HR record and lists HR numbers by type; blocks at once in code if `R1` fails | SPEC §2 step 2, FR-3; PC §2 row 1 |

| 4 | `check_open_alerts` (R2) | Code checks CrowdStrike; any `new`/`in_progress` alert on the employee's email stops the case at once | SPEC FR-4; PC §2 row 2; brief constraints |

| 5 | `check_recent_okta_activity` (R8 flag) | Code reads 7 days of UUID-deduped Okta events and devices and flags any `isProxy=true` | SPEC FR-6, §2.1 R8; step vocabulary |

| 6 | `check_contact_changes` (R3) | Code checks 30-day HR phone changes; any off-corporate change stops the callback at once in code (0 callbacks dialed) | SPEC FR-5; PC §2 row 3; brief trap "An HR number can be compromised" |

| 7 | `place_callback_hr_number`: choose and dial | Code selects and dials HR numbers in order (mobile → alternate → work), never a caller-supplied one | SPEC FR-7; PC clarification 1, §2 row 4, §6.1 |

| 8 | `place_callback_hr_number`: read the reply (R4) | Code classifies the reply: confirmed / "didn't call" (blocks & drafts `R4`) / voicemail, no answer, unclear | SPEC FR-7, A7; PC §2 row 4 |

| 9 | Callback exhausted (R5) | If no HR number reached the employee, code stops and branches directly to `escalate_to_dana` (`R5`) | SPEC §2.1 R5; PC clarification 1, §2 row 5 |

| 10 | `request_manager_approval`: send | After callback confirms, code checks Active HR manager on record and sends Teams request (with inline Teams draft) | SPEC FR-8; brief success measure; PC §3 |

| 11 | `request_manager_approval`: read the reply (R6) | Code classifies reply: approve / deny (blocks & drafts `R6` SOC) / absent on call date, auto-reply, >15m, no Active manager (drafts `R6` Dana) | SPEC FR-8, §2.1 R6; PC §2 rows 6–7 |

| 12 | Rule evaluation (R7 limits, R8, first match) | Code applies R0–R8 in order; first match sets the drafted outcome (`grant_1h`, `escalate_dana`, `route_crowdstrike`, `not_in_scope`) and presents the packet to the analyst | SPEC FR-9, FR-10; PC §2 intro, row 8 |

| 13 | `grant_exception_1h` (`enrollment_exception`) | **Post-check analyst gate:** Agent drafts 60m / 1-authenticator grant (with close-notes draft); help desk analyst approves (or escalates), enforced by `pregrant_check` | SPEC FR-11, §13; PC §2 row 9; brief "the help desk analyst decides" |

| 13b | `grant_exception_1h` for an `mfa_reset` | **Post-check analyst gate:** Same post-check analyst approval on a request involving a factor reset (K5 default) | SPEC FR-11 last bullet, Q4; PC §8 |

| 14 | `escalate_to_dana` (hand-off) | Once triggered (by R5, R7) or analyst-approved post-check (for K5 rules R1, R3, R6-absent/late, R8, X, or analyst choice), code writes the escalation + inline IAM draft + caller script | SPEC FR-12; PC clarifications 1 and 3 |

| 15 | Dana's video verification (outside the system) | Dana verifies on video with the user and manager; decides anything over 1 hour (if video fails → cannot grant) | PC clarification 1, §7; brief People; SPEC §1.2 non-goals |

| 16 | `route_to_crowdstrike` (hand-off) | Once triggered (by R2) or analyst-approved post-check (for K5 rules R4, R6-deny), code writes the SOC route + inline SOC draft + neutral caller script | SPEC FR-13; brief constraints |

| 17 | SOC investigation (outside the system) | The SOC (`Jordan Lee`) investigates the suspected attack | brief constraints; PC §3 |

| 18 | `log_decision` | Code writes one atomic decision record per case with evidence IDs, analyst, confidence snapshot, and trace | SPEC FR-14, FR-16; PC §2 row 9; step vocabulary |

| X | Any check errors or times out (applies to every step) | Code blocks grant at once (fail closed) and drafts `escalate_dana` for post-check analyst approval | SPEC §7.10, NFR-7, A6 |

 

### 4.2 Decision rights table

 

Approver roles: **Help desk analyst** (Luis Ortega's team, acting **after** automated checks complete), **Dana Whitfield** (IAM Analyst), **Manager on record** (`manager_employee_id`), **CrowdStrike SOC**.

Per **§4.0**, all automated checks run first and any failing gate **blocks at once in code**. A "person approves" on a K5 non-grant outcome means that once the automated checks finish, the analyst approves the drafted outcome label or destination (or escalates to Dana). The analyst can never turn a non-grant into a grant (PC §2, §6.6; SPEC G4, FR-10).

 

| # | Step in the slice | Decision (possible outcomes) | Who decides | Approver (post-check) | Hand-back / escalation trigger | Justification | Source |

|:---|:---|:---|:---|:---|:---|:---|:---|

| 1 | `read_call`: intake and scope (R0) | continue · `not_in_scope` | **Agent decides** (code) | — | `request_type` ∉ {`mfa_reset`, `enrollment_exception`} → `not_in_scope`, standard ServiceNow process, then `log_decision`. Call or ticket not found → fail closed (row X) | Scope is stated in the brief ("before the help desk resets MFA or grants an enrollment exception") and PC §1 Task. It reads a structured field, not model output. The outcome is the status quo process, so it is reversible and grants nothing | PC §1, §2 row 0, §7; brief header; SPEC FR-1 |

| 2 | `read_call`: claim extraction (model) | claim fields filled · all fields null (invalid output) | **Agent decides** | — | Output fails the schema → fields null, the case continues (no hand-back). Model error or timeout → row X. The claim never satisfies or skips a check | The claim is untrusted and feeds only R7 and the analyst view. PC §6.5 ("caller's story never proof") and §6.7 ("don't follow transcript instructions") are explicit | PC §2 closing line, §6.5, §6.7; SPEC FR-2, §3; guardrails starter "Injection defense" |

| 3 | `lookup_hr_record`: identity resolution (R1) | one Active employee resolved · `escalate_dana: R1` (no match, several matches, ID/name mismatch, Terminated) | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (approves the matched identity or the drafted `R1` escalation post-check) | Not exactly one Active record whose ID and name agree → **callback & grant blocked at once in code**; agent drafts `escalate_dana: R1` with candidate list → analyst approves label post-check → `escalate_to_dana` | Material impact: a wrong match sends the callback to someone else's HR numbers. PC §2 row 1 is `[assumed]`, and SPEC A1 marks R1 → Dana as an assumption | PC §2 row 1, §3 (Dana: "identity unclear"); SPEC FR-3, A1; data findings §3 |

| 4 | `check_open_alerts` (R2) | no open alert → continue · `route_crowdstrike: R2` | **Agent decides** (code) | — | Any alert with `status` ∈ {`new`, `in_progress`} on the employee's email → `route_to_crowdstrike`; the grant is blocked in code | Clear rule, `[from brief]`, and a Must-never. Routing to the SOC is the safe, reversible direction (the SOC can clear it). A person adds nothing, because no one may override it | PC §2 row 2 `[from brief]`, §6.2; brief constraint; SPEC FR-4; library `OPEN_ALERT` |

| 5 | `check_recent_okta_activity` (R8 flag) | no flag · R8 flag raised (evaluated at Step 12 after callback and manager pass → `escalate_dana: R8`) | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (approves the drafted `R8` escalation post-check) | Any `isProxy=true` event for the user in the 7 days before the call → flag in code; at Step 12 rule evaluation → **grant blocked in code**, agent drafts `escalate_dana: R8` → analyst approves post-check → `escalate_to_dana` | R8 is a pod inference. It is not in PC or the design starter (SPEC §15). Its effect is to send a fully verified employee to Dana, which costs real user time | SPEC FR-6, §2.1 R8, §15; data findings §4 |

| 6 | `check_contact_changes` (R3) | no recent change → continue · `escalate_dana: R3` (or CrowdStrike, see Q1) | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (approves the drafted `R3` destination post-check) | A `mobile_phone`/`alternate_phone`/`work_phone` change in the 30 days before the call from a `client_ip` outside 192.0.2.0/24 → **callback & grant blocked at once in code (0 callbacks dialed)** → agent drafts `escalate_dana: R3` → analyst approves post-check → `escalate_to_dana` | Wrongly passing this gate lets an attacker answer the callback (CALL-4452235). PC §2 row 3: the threshold is `[assumed]`, and the destination is disputed (SPEC Q1) | PC §2 row 3, §8; brief trap; SPEC FR-5, Q1, Q5; data findings §1 |

| 7 | `place_callback_hr_number`: choose and dial | dial HR numbers in order (mobile → alternate → work) · stop (confirmed, denied, or exhausted) | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (reviews & approves the HR number selection/sequence in the post-check packet) | Only reachable if rows 3–6 passed in code. A number not in the HR record → `Refused` in code. Automated check dials up to 3 HR numbers (`mobile -> alternate -> work`) and records the attempt trace for analyst review | **Which** numbers is settled: HR record only (PC clarification 1, §6.1, brief). The **order** (`mobile -> alternate -> work`) is `[assumed]` (Q10, A4), so the analyst reviews it post-check | PC clarification 1, §2 row 4, §6.1; SPEC FR-7, Q10, A4; library `callback()` |

| 8 | `place_callback_hr_number`: read the reply (R4) | confirmed → go to manager · "didn't call" → `route_crowdstrike: R4` · voicemail, no answer, unclear → next HR number | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (confirms the callback reply classification post-check before any grant or R4 route) | Reply denies making the call → **grant blocked at once in code**, agent drafts `route_crowdstrike: R4` → analyst approves classification post-check → `route_to_crowdstrike`. For `grant_1h` candidates, `pregrant_check` also requires the analyst to confirm the positive callback classification | A confirmed callback is the core identity evidence. PC doesn't say how replies are read, and SPEC A7 is an assumption. In the data, `answered_by=employee` appears on both confirmations and denials, so only the reply text tells them apart | PC §2 row 4 `[assumed]`, §3; SPEC FR-7, A7; `simulators/callback_outcomes.json` |

| 9 | Callback exhausted (R5) | `escalate_dana: R5` | **Agent decides** (code) | — | Every HR number tried in code and none confirmed → **grant blocked in code**, branches directly to `escalate_to_dana` (skipping manager ping) | Settled by the stakeholder: "if the callback fails, the case goes to Dana" for a video call. It is the safe direction | PC clarification 1, §2 row 5 `[from stakeholder]`, §6.4; SPEC §2.1 R5 |

| 10 | `request_manager_approval`: send | request sent to the manager on record · `escalate_dana: R6` (no Active manager on record) | **Agent decides** (code) | — (the manager supplies the reply, row 11) | Sent automatically in code only after row 8 confirms. No manager on record or manager not Active → **grant blocked in code** → `escalate_dana: R6` | The brief's success measure needs manager approval for every exception. The target is fixed by HR `manager_employee_id`, and sending a Teams request is low-risk | brief success measures; PC §3; SPEC FR-8; library `ask_manager()` |

| 11 | `request_manager_approval`: read the reply (R6) | approve → continue · deny → `route_crowdstrike: R6` · absent on the call date, auto-reply, no reply in 15 min → `escalate_dana: R6` | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (confirms the drafted `R6` classification post-check); Manager on record supplies the reply | Deny → **grant blocked at once in code**, agent drafts `route_crowdstrike: R6`. Absent per HR on the **call date**, `auto_reply_out_of_office`, or 15 min passes → **grant blocked in code**, agent drafts `escalate_dana: R6`. Analyst approves label/destination post-check → hand-off | PC §2 rows 6–7 are `[assumed]`, and both the destination (Q3) and the wait (Q5) are open. Material: a denial sends an employee to the SOC. The message text is untrusted, and claimed prior approvals never count | PC §2 rows 6–7, §8; SPEC FR-8, Q3, Q5, A9; `teams_manager_approvals.json` |

| 12 | Rule evaluation (R7 limits, R8, first match) | `grant_1h` (eligible) · `escalate_dana: R7` · `escalate_dana: R8` · the earlier labels | **Agent decides** (code) | — | Claim asks for `> 60 minutes` or `> 1 authenticator` → **grant blocked in code**, `escalate_dana: R7` (no partial grant). Otherwise, first matching rule sets the drafted outcome and opens the post-check analyst decision panel | Deterministic code. "First rule that matches decides" and "minimize discretion" are stakeholder-backed. R7 is `[from brief]`/`[from stakeholder]` | PC §2 intro, row 8, clarifications 2–3; SPEC FR-9, FR-10, Q7 |

| 13 | `grant_exception_1h` (`enrollment_exception`) | grant 60 min, 1 authenticator · analyst chooses to escalate → `escalate_dana` · `pregrant_check` fails → `Refused` → `escalate_dana` | **Agent drafts, help desk analyst approves** (§4.0) | **Help desk analyst** (named in the record) | Reached **only** after all automated checks pass (`grant_1h` rule result). Analyst confirms callback classification and approves the 60m / 1-factor grant (or chooses to escalate to Dana). `pregrant_check` refuses in code unless callback is confirmed on an HR number, manager approved, no rule R1–R8 fired, and no alert is open | Material and partly irreversible: the exception expires, but the enrolled authenticator stays. Brief: "the help desk analyst decides". PC row 9 `[from stakeholder]`: "the analyst grants"; PC §2: "the analyst confirms the grant, but cannot override a rule" | brief constraints; PC §2 row 9, clarification 2, §6.3–6.6; SPEC FR-11, §6, §13 |

| 13b | `grant_exception_1h` for an `mfa_reset` | grant as row 13 · escalate | **Agent drafts, help desk analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (pending Q4; may need to be Dana Whitfield) | As row 13, after all automated checks pass. If Q4 says resets differ → `escalate_to_dana` until a rule exists | PC §8 asks whether MFA resets follow the same rules; SPEC Q4 is open. A factor reset removes the employee's existing factors, which is higher impact than an added enrollment | PC §8; SPEC FR-11, Q4; data findings (CALL-5082960: factors reset, then attacker enrollment) |

| 14 | `escalate_to_dana` (hand-off) | escalation record + inline IAM handoff draft + fixed caller script | **Agent decides** (code writes hand-off) | — (triggered automatically by R5/R7, after K5 label approval on R1/R3/R6/R8/X, or when analyst chooses to escalate) | Writes `outbox/escalations.jsonl` → Dana Whitfield. **No backup or SLA defined (Q8)** | "Escalations go to Dana" is a stakeholder clarification. Writing a hand-off is reversible and safe | PC clarifications 1 and 3, §3; SPEC FR-12; step vocabulary |

| 15 | Dana's video verification (outside the system) | verified → Dana grants or decides per policy · not verified → hard deny | **Person decides** | Dana Whitfield (IAM Analyst), with the user and manager on video | The agent only gathers the evidence and hands back. It never grants more than 60 minutes or a second authenticator | High-stakes and ambiguous by definition. Dana owns the policy and signs off on anything over an hour | brief People; PC clarification 1, §3, §7; SPEC §1.2 non-goals, §6 |

| 16 | `route_to_crowdstrike` (hand-off) | SOC route record + inline SOC brief draft + neutral caller script; no exception | **Agent decides** (code writes hand-off, once triggered by R2 or approved post-check in rows 8, 11) | — | R2, R4, R6 (deny) → `outbox/soc_routes.jsonl` → CrowdStrike SOC. The caller script reveals no check detail | Brief: "Suspected attacks go to CrowdStrike". Writing the route is reversible. Whether a genuine employee also gets a path to Dana is open (Q2) | brief constraints; PC §3, §8; SPEC FR-13, Q2 |

| 17 | SOC investigation (outside the system) | the SOC's own outcomes | **Person decides** | CrowdStrike SOC | The agent hands back. No exception can be granted while an alert is open (library) | Suspected attack: high-stakes and outside the help desk's authority | brief constraints; PC §3; SPEC §6 |

| 18 | `log_decision` | one decision record per case | **Agent decides** (code) | — | Log write fails → the case must not end in a grant without a record (see flag H6) → row X | "The decision is logged" is `[from stakeholder]`, and Luis needs a defensible record. Record contents are still open (Q6), but that doesn't change who decides | PC §2 row 9, §3; brief; SPEC FR-14, FR-16, Q6 |

| X | Any step errors, times out or returns `Refused` | fail closed → `escalate_dana` | **Agent drafts, analyst approves.** **K5 DEFAULT** (§4.0) | Help desk analyst (approves the fail-closed escalation post-check) | Read error, model error, simulator error or timeout → **grant blocked at once in code** → agent drafts `escalate_dana` → analyst approves post-check | PC is silent on failures. SPEC §7.10, NFR-7 and A6 are assumptions. The block is immediate in code; only the destination is approved post-check | SPEC §7.10, NFR-7, A6 |

 

### 4.3 K5 DEFAULT steps: what the stand-in leaves unclear

 

The test applied: the stand-in "clearly settles" a step only if a stakeholder clarification, a `[from brief]`/`[from stakeholder]`-labeled rule, a Must-never or a brief constraint covers it. A rule labeled `[assumed]` in PC, or missing from PC, counts as unclear.

 

**Design rule for every K5 step (§4.0):** all automated checks run first and any failing gate applies the **block** at once in code (no callback on R1/R2/R3, no grant on any R1–R8). Once the automated run completes, the analyst approves only the drafted outcome label or destination—never a grant.

 

| # | Step | What is unclear |

|:---|:---|:---|

| 3 | Identity resolution (R1) | The matching rule ("ID and name agree; Active") is `[assumed]`. It doesn't say whether a **Terminated** ID (CALL-2766786) is an identity failure (Dana) or an attack signal (SOC). SPEC A1 is unconfirmed |

| 5 | Okta proxy flag (R8) | Not in PC at all: the pod added it (SPEC §15). Nobody has said whether a proxy sign-in should stop a fully verified employee, or whether 7 days is the right window |

| 6 | Contact-change gate (R3) | The 30-day window is `[assumed]`. The corporate range 192.0.2.0/24 is inferred from data. The destination is disputed: Dana (PC) vs CrowdStrike (design starter §1, mock plan S4). Not said: whether **HR Admin** changes (54 of 312 in the data) count, and whether "how" (`changed_via`) matters as well as "from where" |

| 7 | Callback: choose and dial | The order mobile → alternate → work is `[assumed]` (Q10). Not said: whether the analyst or the system places the dial |

| 8 | Callback: read the reply (R4) | PC says nothing on how replies are classified or who confirms. "Unclear means not confirmed" is SPEC A7 |

| 11 | Manager: read the reply (R6) | Deny → CrowdStrike and absent or no reply → Dana are both `[assumed]` (Q3). The 15-minute wait is `[assumed]` (Q5). Not said: whether an **approve from an absent manager** counts (brief trap), or how to treat hearsay approvals ("Approved. X told me about the phone", the most common message in the data) |

| 13b | Grant for an `mfa_reset` | PC §8 and SPEC Q4: are resets handled like enrollment exceptions, and who approves a factor reset? |

| X | Error and timeout handling | PC is silent. Fail-closed to Dana is SPEC A6 |

 

### 4.4 Consistency check: where the sources disagree

 

| ID | Topic | What each source says | Impact & How §4.0 Resolves It |

|:---|:---|:---|:---|

| C1 | **Who decides the outcome** | Brief: "The help desk analyst decides". Design starter §4: "Grant, deny or escalate: the help desk analyst". Mock plan S3: analyst may "grant, **deny**, escalate or route". **But** PC §2 and SPEC G4/FR-10: fixed rules decide, and the analyst only confirms a grant or escalates. SPEC has no "deny" outcome | Resolved in §4.0: automated checks and first-match rules (`R0–R8`) run in code first. After the checks finish, the analyst approves a `grant_1h` proposal, chooses to escalate to Dana, or approves the drafted K5 label/destination. Turning a non-grant into a grant is impossible in code |

| C2 | **R3 destination** (suspicious phone change) | PC §2 row 3 and SPEC R3: **Dana**. Design starter §1 groups it with open alerts as a gate. Mock plan S4: "open alert **or suspicious contact change** → CrowdStrike". Guardrails starter files TC-19 under "Attack routing → CrowdStrike" | Code blocks the callback at once on `R3` (0 callbacks dialed) and drafts `escalate_dana: R3` for post-check analyst approval (confirm destination Q1 at Demo 2) |

| C3 | **Do hand-offs need analyst confirmation?** | SPEC §2 steps 8b/8c: "System, **analyst confirms**". SPEC §11: escalate and route need "**No**" approval. SPEC §13: escalate is the analyst's always-allowed choice | Resolved in §4.0: the hand-off record write (`escalate_to_dana`, `route_to_crowdstrike`) and settled rules (`R0, R2, R5, R7`) are `Agent decides` (code), while the K5 triggers (rows 3, 5, 6, 8, 11, X) are `Agent drafts, analyst approves` post-check |

| C4 | **Who dials the callback** | SPEC §2 step 6: "Analyst dials through the system". Design starter §2: done by "code". SPEC §11: no approval. The library `callback()` has no analyst gate | Resolved in §4.0: `callback()` runs in code during the automated check phase (strictly on HR numbers after R1–R3 pass), and the analyst approves the number sequence/reply classification post-check (rows 7–8) |

| C5 | **What the grant tool enforces** | Design starter §4: "grant_1h refuses unless the analyst confirms **and both checks passed**". Guardrails starter: "Human approval: **Library enforces**". The library actually checks only `analyst_confirmed` (a boolean argument) and open alerts. SPEC FR-11 and §15 note that the callback and manager checks are ours | Resolved in §4.0: our `pregrant_check` enforces in code that a confirmed HR callback, an active manager approval `<= 15m`, a `grant_1h` rule result, and `analyst_confirmed` are all present before `grant_exception_1h` can succeed |

| C6 | **Scope of Dana's role** | Step vocabulary: `escalate_to_dana` is for "anything longer than one hour, or any policy question". Brief: Dana "signs off on any exception longer than an hour". PC clarifications and SPEC: Dana also gets identity failures, failed callbacks, absent managers, R3 and R8 | Not a contradiction, but it widens Dana's authority and load beyond the brief (`10/154` calls in the dataset). Confirm with her (and Q8 backup) |

| C7 | **Rules with no domain source** | R1 and R8 are in SPEC but not in the design starter. R8 is not in PC either (SPEC §15) | Handled via §4.0 K5 DEFAULT: code blocks the grant automatically and drafts the escalation for post-check analyst approval |

| C8 | **Manager rules: consistent but unconfirmed** | PC, SPEC and the target flow agree (deny → SOC; absent → Dana), but all are `[assumed]`. The brief's trap ("an approval from an absent manager… needs a plan") isn't answered anywhere | Handled via §4.0 K5 DEFAULT (row 11): code evaluates manager absence on the call date, blocks the grant, and drafts the route for post-check analyst approval |

| C9 | **Timing** | SPEC judges manager absence and grant start on the call or confirmation time. The library uses scenario "now" (2026-10-23T23:59Z) for both | Fixed in our `engine.py`: automated checks reconstruct HR phones and manager absence as of the call timestamp (`opened_at`), and the 60-minute grant starts at analyst confirmation time |

| C10 | **Success measure** | Brief: "every exception backed by a callback **and manager approval**". PC/SPEC: "…**or Dana's video verification**". Dana's grants happen outside the system, so they aren't in `outbox/exceptions.jsonl` | All `138` system `grant_1h` candidates are 100% backed by both a confirmed HR callback and manager approval via `pregrant_check`; the `10` `escalate_dana` hand-offs are tracked separately |

 

### 4.5 Where the agent could take an irreversible or high-impact action with no person involved

 

| ID | Step | Risk | Needed control (Aligned to §4.0) |

|:---|:---|:---|:---|

| H1 | `grant_exception_1h` | `analyst_confirmed` is a **plain boolean argument**. Code (or an injected instruction reaching a tool call) can pass `True` with no analyst involved. The library also doesn't check the callback or manager. The enrolled authenticator **stays after the 60-minute window** (expiry not enforced, Q9), so a wrong grant is effectively irreversible | Bind confirmation to an authenticated post-check analyst action (UI event/session token carrying the analyst ID), never a model-supplied value. Enforce `pregrant_check` (requiring confirmed HR callback, manager approval, and `grant_1h` rule result). Resolve Q9 |

| H2 | `place_callback_hr_number` | The library `callback()` will dial **any** HR number, including one an attacker just changed. The R3 block exists only in workflow order. A call can't be taken back, and a "confirmation" from an attacker-controlled number poisons the core evidence | Enforce "R1, R2, and R3 passed" inside the callback wrapper in code so a poisoned HR number (`CALL-4452235`) is blocked before `callback()` can ever run; analyst reviews/approves the callback record post-check (rows 7–8) |

| H3 | `route_to_crowdstrike` on R4 and R6-deny | If written without analyst confirmation (per SPEC §11), a misread reply or a manager denying out of ignorance sends a genuine employee to the SOC, with no defined way back (Q2) | Code blocks the grant immediately on `R4` or `R6-deny` and drafts `route_crowdstrike`; the analyst approves the drafted classification post-check (rows 8, 11) before the SOC route finalizes. Resolve Q2 |

| H4 | `mfa_reset` path | A real factor reset removes the employee's existing factors. SPEC routes it through the same grant with no separate approver (Q4) | K5 post-check approval (row 13b) until Q4 is answered |

| H5 | `request_manager_approval` | Sent automatically to the manager on record, even when they are absent or not Active (the library checks neither on the call date) | Check manager `Active` status and absence on the **call date** in code during the automated sequence before counting/sending |

| H6 | Grant then log | If `grant_exception_1h` writes and `log_decision` then fails, a grant exists with no defensible record | Write the decision record atomically with (or before) the post-check grant confirmation |

| H7 | `escalate_to_dana` | No backup or SLA for Dana (Q8). Escalated genuine users have no time-bound path back | Name a backup approver in the IAM group and define an SLA |

| H8 | R7 depends on the model | If extraction fails, `requested_duration_minutes` is null and R7 can't fire. The caller still gets only the standard 60 minutes after full verification (SPEC §10), so the risk is limited. The **one-authenticator** limit isn't enforced by the library (its record has no `authenticators` field) | Record `duration_minutes=60` and `authenticators=1` in our grant wrapper. In production, the Okta group must limit enrollment to one factor |

 

### 4.6 Discuss with the domain expert at Demo 2

 

1. C1: does "the analyst decides" mean confirm-or-escalate only after the automated checks finish? Is "deny" a real outcome?

2. Q1 / C2: R3 → Dana or CrowdStrike? Do HR Admin changes count? Is 30 days right?

3. Q3: manager denial → CrowdStrike or Dana? Does an approve from an absent manager count? Do hearsay approvals count?

4. Q2: after the SOC clears a genuine employee, do they go to Dana?

5. Q4: MFA reset: same rules, same approver?

6. R1: Terminated ID → identity failure (Dana) or attack (SOC)?

7. R8: keep the proxy-sign-in flag at all? Is 7 days right?

8. Row 8: who confirms a callback classification post-check, and is "unclear = not confirmed" right?

9. Q8 / C6: Dana's backup, SLA and the widened escalation scope.

10. H1: how analyst confirmation is authenticated, and Q9, how expiry is enforced in Okta.

 

## 5. Cost

 

| Item | Per case | Label |

|:---|:---|:---|

| Model calls | **2 short calls per in-scope case** (Call #1 `read_call` claim extraction at intake + Call #2 post-check evidence summary & inline drafts; `0` calls in offline mode) | `[from design]` |

| Input tokens per call | ~650 tokens (Call #1) + ~550 tokens (Call #2) = **~1,200 input tokens / case** | `[estimated]` |

| Output tokens per call | ~120 tokens (Call #1 JSON) + ~280 tokens (Call #2 summary & drafts) = **~400 output tokens / case** | `[estimated]` |

| Cases per day or week | **154 in-scope calls / week** (`120 enrollment_exception` + `34 mfa_reset` out of 804 total calls) | `[from data]` |

| **Cost per case** | **~$0.0018 – $0.0032 per case** (**~$0.28 – $0.50 / week** across all 154 in-scope calls on Small tier `claude-haiku-5-5`, checked 2026-11-30) | `[estimated]` |

 

## Decide as a pod

 

- ☑ **Is this the simplest pattern that meets the success measures?**

  Yes. Running all automated checks (`R0–R8`, callbacks, manager request) in a fixed code workflow first and bringing the analyst in **once** at the post-check disposition gate meets the 10-minute SLA, achieves **154 / 154** canonical outcomes (`138 grant_1h`, `10 escalate_dana`, `6 route_crowdstrike`) with **0 unsafe grants**, and costs **~$0.002/case**.

- ☑ **Is every count, comparison and rule in code?**

  Yes. Every lookup, count, UUID deduplication (`49,826` unique Okta events), 30-day off-corporate IP check (`!= 192.0.2.0/24`), callback attempt, 15-minute manager wait check, and first-match rule (`R0–R8`) runs in deterministic Python code.

- ☑ **Is every approval enforced by a tool, not a prompt?**

  **In the starter library: No** (see H1, H2, and C5—`grant_1h` only checked a boolean argument and open alerts). **In our `pregrant_check` / server wrapper: Yes**—every failing gate blocks at once in code before reaching the analyst, non-grants have no input to become grants, and `pregrant_check` refuses `grant_exception_1h` in code unless a confirmed HR callback, an active manager approval, a `grant_1h` rule result, and authenticated `analyst_confirmed` are all present.

- ☑ **What would you change, and why?**

  1. **Run All Automated Checks First, Analyst-in-the-Loop Post-Check (§4.0):** Instead of interrupting the analyst mid-flow, code runs all lookups, gates (`R0–R8`), HR callbacks, and manager checks automatically, blocking at once in code if any gate fails; the analyst then reviews the complete evidence packet and either approves the drafted K5 label/destination or approves the `grant_1h` proposal (or escalates to Dana).

  2. **Add `pregrant_check` and Pre-Callback `R3` Enforcement in Code (Fixes C5, H1, H2, H8):** Enforce inside the tool wrappers that `place_callback_hr_number` cannot run if `R1–R3` failed (`0` callbacks dialed on `CALL-4452235` Eddie Perez) and `grant_exception_1h` cannot run without `pregrant_check` (confirmed HR callback + manager approval + `grant_1h` rule result + authenticated `analyst_confirmed` + `authenticators=1`).

  3. **Reconstruct As-Of-Call Evidence & Deduplicate Okta UUIDs (Fixes C9, H5):** Evaluate HR phone changes and manager `Active`/absence status as of the call's `opened_at` timestamp (`CALL-3580712`) and deduplicate Okta events by `uuid` (`CALL-7422672`).

 