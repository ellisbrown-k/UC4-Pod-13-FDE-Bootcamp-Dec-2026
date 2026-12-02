# UC1 SaaS Control Assurance

**Prove every day that the controls against SaaS data theft are working.** · Track: Continuous Controls Monitoring

**Data pack:** UC1_SaaSControlAssurance_data_pack_v3 · **Scenario time (“now”):** 2026-10-16T23:59:00Z

## Problem

Calderwick’s GRC team tests SaaS controls once a year, by hand, from screenshots. Last year’s assessment found SMS MFA, enrollment from any network and service accounts without MFA, and nobody can say whether they were fixed. After the ShinyHunters headlines, the audit committee asked for daily evidence that these controls work.

## People

| Name | Role | What they need |
|---|---|---|
| **Priya Raman** | GRC Analyst | Spends about three weeks each cycle collecting screenshots for 120 IT controls. Wants that time for exceptions. |
| **Marcus Webb** | Salesforce Platform Owner | Owns Salesforce settings. Wants findings that name the exact setting to change. |
| **Elena Vasquez** | CISO | Presents to the audit committee next month and will be asked whether Calderwick is exposed to these attacks. |

## Success measures

- Controls tested daily instead of yearly
- Every finding names the setting, evidence and owner
- A test cycle takes under a day of analyst time

## Constraints

- Read-only access to every platform
- GRC reviews findings before owners see them

## The data

**Systems to simulate:** Okta, Salesforce, Microsoft 365 and Snowflake admin APIs, ServiceNow

| File | Rows | What it is |
|---|---|---|
| `data/snapshots/<date>/okta.json` | 7 days | Okta authenticators, enrollment and sign-on policies, network zones |
| `data/snapshots/<date>/salesforce.json` | 7 days | Salesforce session, network and connected-app settings |
| `data/snapshots/<date>/entra.json` | 7 days | Entra authorization and conditional access settings |
| `data/snapshots/<date>/snowflake.json` | 6 of 7 days | Snowflake network policies, account parameters, auth policies, ACCOUNTADMIN grants |
| `data/snapshots/collector_log.csv` | 28 | The evidence collector’s run log, one row per platform per day |
| `data/okta_admin/users.csv` | 7,800 | Okta users and service accounts with factors |
| `data/salesforce_admin/users_api_enabled.csv` | 3,200 | Salesforce users with API Enabled and View All Data, and where each comes from |
| `data/salesforce_admin/sf_setup_audit_trail.csv` | 323 | Salesforce setup changes, last 30 days |
| `data/snowflake_admin/users.csv` | 261 | Snowflake users, auth method, roles |
| `data/controls_library.csv` | 120 | All 120 IT controls |
| `data/approved_lists.json` | — | Approved API and View All Data users, service-account MFA exceptions, limits |
| `data/prior_findings.csv` | 14 | 2025 findings with owners’ reported status |
| `data/servicenow/owners.csv` | 6 | Setting owners per platform |

Full field lists are in the pack’s `data_dictionary.md`. Starter inventory with key fields and what to watch for: `module-1-problem-to-mock/starters/uc1/02-data-inventory.csv`.

**Step vocabulary for traces:** `load_control_library`, `select_controls`, `pull_config_snapshot`, `evaluate_control`, `compare_to_prior_run`, `lookup_owner`, `draft_finding`, `submit_for_grc_review`

## What makes this hard

Where pods tend to get caught. Plan for these from Day 1.

| Trap | What to do |
|---|---|
| **Not every export can be trusted** | Check where each daily export came from and whether it’s complete before you test against it. A missing or wrong export must give “not tested”, never “pass”. |
| **Owners’ status isn’t evidence** | Last year’s findings show what owners say. Re-test each one against the exports; don’t copy the reported status. |
| **Exports change shape** | Field names and structure can shift between days. Parse defensively and fail loudly. |
| **Configured isn’t applied** | A policy can exist without being in force. Check the setting that applies it, not just its definition. |
| **Exceptions expire** | Approved exceptions have expiry dates. Test them against scenario time. |

**All five use cases share one world.** People, vendors and systems appear in more than one pack, and something you find in one may explain another.

## Starters by module

| Module | Starter |
|---|---|
| 1 · Problem to mock | `../module-1-problem-to-mock/starters/uc1/` |
| 2 · Design and evals | `../module-2-design-and-evals/starters/uc1/` |
| 3 · Build and test | `../module-3-build-and-test/starters/uc1/` |
| 4 · Harden and hand off | `../module-4-harden-and-hand-off/starters/uc1/` |
