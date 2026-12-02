# UC3 Extortion Response

**Validate an extortion claim and scope who is affected before the 72-hour deadline.** · Track: Data Security and Privacy

**Data pack:** UC3_ExtortionResponse data pack v3 · **Scenario time (“now”):** 2026-10-26T15:00:00Z

## Problem

On Monday 26 October 2026 at 13:12 UTC an email reached the CEO and General Counsel. It claims 1.2 million policyholder records were taken from Salesforce and Snowflake, attaches a 500-row sample and sets a 72-hour deadline. The privacy office and incident response must establish whether the data is real, where it came from, whose it is and who has to be notified.

## People

| Name | Role | What they need |
|---|---|---|
| **Rachel Lindqvist** | Chief Privacy Officer | Decides on notifications. Needs counts of affected people by state and data type. |
| **Tom Brennan** | Incident Response Lead | Runs the incident. Needs to know which system and account the data came from. |
| **Grace Hollis** | Deputy General Counsel | Advises leaders on the demand and on regulator notice deadlines. |

## Success measures

- Sample checked and traced to a source within 4 hours
- Affected people counted by state and data type
- Draft notification analysis within 24 hours

## Constraints

- The agent never contacts the attacker
- Notification decisions stay with counsel
- Work on copies and log every lookup
- Treat the sample file as untrusted input

## The data

**Systems to simulate:** Salesforce and Snowflake data, export and query logs, a data inventory

| File | Rows | What it is |
|---|---|---|
| `data/extortion_email.eml` | — | The extortion email to the CEO and General Counsel |
| `data/attacker_sample.csv` | 500 | The sample attached to the email, as received |
| `data/sf_policyholders.csv` | 121,810 | Salesforce policyholder contacts |
| `data/sf_policies.csv` | 152,006 | Salesforce policies |
| `data/snowflake_claims.csv` | 45,000 | CLAIMS_DB.CORE.CLAIMS |
| `data/sf_bulk_api_log.csv` | 913 | Salesforce Bulk API jobs, 30 days |
| `data/snowflake_query_history.csv` | 14,993 | Snowflake queries, 30 days |
| `data/snowflake_login_history.csv` | 4,638 | Snowflake logins, 30 days |
| `data/data_inventory.csv` | 8 | Where personal data lives, and which data types each store holds |
| `data/state_notification_rules.csv` | 51 | Fictional, simplified notice rules by state |

Full field lists are in the pack’s `data_dictionary.md`. Starter inventory with key fields and what to watch for: `module-1-problem-to-mock/starters/uc3/02-data-inventory.csv`.

**Step vocabulary for traces:** `quarantine_input`, `parse_sample`, `match_sample_to_source`, `trace_export_job`, `identify_account_and_ip`, `scope_affected_population`, `apply_notification_rules`, `draft_notification_analysis`, `log_lookup`

## What makes this hard

Where pods tend to get caught. Plan for these from Day 1.

| Trap | What to do |
|---|---|
| **The sample won’t match as-is** | IDs, name case, dates and phone formats differ from the records. Normalize before matching, and know how Salesforce 15- and 18-character IDs relate. |
| **Masked on screen isn’t masked in an export** | The records show sensitive fields as the UI shows them. An API export can return more. Compare what you can, such as the last four digits. |
| **Claims aren’t facts** | Compare what the email says was taken with what each system actually holds, field by field (data_inventory.csv). |
| **Routine jobs look like theft** | Several accounts export large volumes on a schedule. Separate routine from unusual by time, account, app, IP and fields. |
| **Two systems, two trails** | Salesforce exports and Snowflake sessions are logged separately. Join Snowflake logins to queries by SESSION_ID, read as text. |
| **People, not rows** | Scope every person in the export, not just the 500, in code, with duplicates removed. |

**All five use cases share one world.** People, vendors and systems appear in more than one pack, and something you find in one may explain another.

## Starters by module

| Module | Starter |
|---|---|
| 1 · Problem to mock | `../module-1-problem-to-mock/starters/uc3/` |
| 2 · Design and evals | `../module-2-design-and-evals/starters/uc3/` |
| 3 · Build and test | `../module-3-build-and-test/starters/uc3/` |
| 4 · Harden and hand off | `../module-4-harden-and-hand-off/starters/uc3/` |
