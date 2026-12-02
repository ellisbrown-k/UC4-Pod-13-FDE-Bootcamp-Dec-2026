# UC5 Entitlement Right-Sizing

**Find Salesforce users who can see far more than their job needs.** · Track: Enterprise Application Security

**Data pack:** UC5_EntitlementRightSizing_data_pack_v3 · **Scenario time (“now”):** 2026-10-23T23:59:00Z

## Problem

Calderwick’s enterprise application security team has never mapped who can see what in Salesforce. Access is additive: profiles, permission sets and sharing rules have piled up for years, and nothing takes access away. Some Kansas City agency reps can see every policyholder in the country, and hundreds of users have the API access Data Loader needs.

## People

| Name | Role | What they need |
|---|---|---|
| **Ravi Iyer** | Enterprise App Security Analyst | Works out each user’s real access by hand across five setup screens. There are 3,200 active users. |
| **Marcus Webb** | Salesforce Platform Owner | Wants least privilege without breaking reports, flows or the agency portal. |
| **Denise Calloway** | Regional Sales Manager - Central | Approves access for 40 reps and will push back on anything that slows quoting. |

## Success measures

- Each user’s effective access explained on one screen
- View All Data and API Enabled held only by users who need them
- Every proposed change approved or rejected within a week

## Constraints

- Recommend changes only, with no direct edits
- Managers approve every removal
- Do not break reports or flows

## The data

**Systems to simulate:** Salesforce users, profiles, permission sets, sharing settings, event logs, HR data

| File | Rows | What it is |
|---|---|---|
| `data/sf_users.csv` | 3,340 | Every Salesforce user, active and deactivated |
| `data/profiles.json` | 25 | Profiles and their system permissions |
| `data/permission_sets.json` | 80 | Permission sets on top of profiles |
| `data/permission_set_assignments.csv` | 13,188 | Who holds which permission set, since when |
| `data/roles.json` | 25 | Role hierarchy |
| `data/sharing_settings.json` | — | Org-wide defaults and sharing rules |
| `data/event_log_api.csv` | 1,120 | Daily API use per user, 90 days |
| `data/event_log_access.csv` | 216,379 | Daily records viewed per user by record region |
| `data/dependencies.json` | — | Flows, reports, portal pages and integrations that rely on access |
| `data/hr_directory.csv` | 7,743 | HR titles, territories, managers, status, title changes |
| `data/setup_audit_trail.csv` | 2,843 | Permission set and deactivation history since 2021 |

Full field lists are in the pack’s `data_dictionary.md`. Starter inventory with key fields and what to watch for: `module-1-problem-to-mock/starters/uc5/02-data-inventory.csv`.

**Step vocabulary for traces:** `lookup_user`, `resolve_effective_access`, `compare_to_peers`, `check_usage`, `check_hr_status`, `check_dependencies`, `recommend_change`, `request_manager_approval`, `log_decision`

## What makes this hard

Where pods tend to get caught. Plan for these from Day 1.

| Trap | What to do |
|---|---|
| **Effective access is a calculation** | Profile plus permission sets plus role plus sharing rules plus org-wide defaults. Compute it in code; don’t ask a model to read settings. |
| **Same permission, different reasons** | Two permission sets can grant the same right for different purposes. Check dependencies.json before proposing a removal. |
| **Usage isn’t need** | 90 days of logs miss quarterly tasks. Show usage as evidence, not proof. |
| **HR and Salesforce disagree** | Users change titles, leave, or have no HR record. Each mismatch needs a different recommendation. |
| **Managers decide** | Denise approves only what she understands. Each proposal needs a plain reason and the quoting impact. |

**All five use cases share one world.** People, vendors and systems appear in more than one pack, and something you find in one may explain another.

## Starters by module

| Module | Starter |
|---|---|
| 1 · Problem to mock | `../module-1-problem-to-mock/starters/uc5/` |
| 2 · Design and evals | `../module-2-design-and-evals/starters/uc5/` |
| 3 · Build and test | `../module-3-build-and-test/starters/uc5/` |
| 4 · Harden and hand off | `../module-4-harden-and-hand-off/starters/uc5/` |
