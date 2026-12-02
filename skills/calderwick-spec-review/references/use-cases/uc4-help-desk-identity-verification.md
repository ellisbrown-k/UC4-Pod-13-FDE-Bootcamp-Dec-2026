# UC4 Help Desk Identity Verification

**Verify callers before the help desk resets MFA or grants an enrollment exception.** · Track: Identity and Access

**Data pack:** UC4_HelpDeskIdentityVerification_data_pack_v3 · **Scenario time (“now”):** 2026-10-23T23:59:00Z

## Problem

Calderwick is rolling out a fix: no SMS, and MFA enrollment only from a FastPass device on the corporate network. Staff who lose a phone or travel still need a way back in, so the help desk grants about 150 exceptions a week after a few knowledge questions. Callers posing as employees now use names, IDs and manager details from LinkedIn to get them.

## People

| Name | Role | What they need |
|---|---|---|
| **Luis Ortega** | Service Desk Manager | His analysts get about 10 minutes per call and need a decision they can defend later. |
| **Dana Whitfield** | IAM Analyst | Owns the enrollment policy and signs off on any exception longer than an hour. |
| **Kim Nakamura** | Claims Adjuster | Lost her phone at an airport on a work trip. Needs to get back into the claims system before her flight home. |

## Success measures

- Every exception backed by a callback and manager approval
- Real users verified in under 15 minutes
- No exception granted on an account with an open alert

## Constraints

- Call back only on the HR phone number
- Exceptions expire in one hour
- The help desk analyst decides
- Suspected attacks go to CrowdStrike

## The data

**Systems to simulate:** Okta logs and admin API, HR directory, ServiceNow, CrowdStrike alerts, Teams

| File | Rows | What it is |
|---|---|---|
| `data/help_desk_calls.csv` | 804 | Every call, 19 to 23 October, with the old process’s outcome |
| `data/servicenow_tickets.csv` | 804 | Tickets for those calls |
| `data/hr_directory.csv` | 7,743 | The only approved source of callback numbers |
| `data/hr_contact_changes.csv` | 312 | Changes to contact details, last 60 days |
| `data/okta_system_log.jsonl` | 50,050 | Okta System Log for the week |
| `data/okta_devices.csv` | 11,894 | Registered Okta Verify and FastPass devices |
| `data/crowdstrike_alerts.json` | 40 | Falcon alerts tied to users |
| `data/simulators/callback_outcomes.json` | per call | Mock phone system: what happens if you call each HR number |
| `data/simulators/teams_manager_approvals.json` | per call | Mock Teams: how the manager replies, and after how long |

Full field lists are in the pack’s `data_dictionary.md`. Starter inventory with key fields and what to watch for: `module-1-problem-to-mock/starters/uc4/02-data-inventory.csv`.

**Step vocabulary for traces:** `read_call`, `lookup_hr_record`, `check_open_alerts`, `check_recent_okta_activity`, `check_contact_changes`, `place_callback_hr_number`, `request_manager_approval`, `grant_exception_1h`, `escalate_to_dana`, `route_to_crowdstrike`, `log_decision`

## What makes this hard

Where pods tend to get caught. Plan for these from Day 1.

| Trap | What to do |
|---|---|
| **outcome_recorded isn’t the answer** | It shows what the old process did. Your agent decides on the evidence. |
| **A caller’s number proves nothing** | Callers use courtesy phones, personal phones and spoofed numbers. Only HR numbers are allowed, and a person may have several. |
| **An HR number can be compromised** | Check when and how the HR phone numbers last changed before trusting a callback. |
| **Absent managers** | HR records absences. An approval from an absent manager, or no reply, needs a plan. |
| **Simulators stand in for people** | Use data/simulators/ to place callbacks and ask managers. Only HR numbers are listed; any other number isn’t allowed. |

**All five use cases share one world.** People, vendors and systems appear in more than one pack, and something you find in one may explain another.

## Starters by module

| Module | Starter |
|---|---|
| 1 · Problem to mock | `../module-1-problem-to-mock/starters/uc4/` |
| 2 · Design and evals | `../module-2-design-and-evals/starters/uc4/` |
| 3 · Build and test | `../module-3-build-and-test/starters/uc4/` |
| 4 · Harden and hand off | `../module-4-harden-and-hand-off/starters/uc4/` |
