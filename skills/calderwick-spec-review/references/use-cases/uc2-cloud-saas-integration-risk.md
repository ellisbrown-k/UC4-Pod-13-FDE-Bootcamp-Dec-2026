# UC2 Cloud and SaaS Integration Risk

**Find risky app and cloud integrations, and shut down stolen tokens fast.** · Track: Cloud Security

**Data pack:** UC2_CloudAndSaaSIntegrationRisk_data_pack_v3 · **Scenario time (“now”):** 2026-10-21T16:00:00Z

## Problem

Calderwick’s cloud security team has never reviewed the apps and keys connected to Salesforce, Microsoft 365 and Snowflake. On 20 October 2026 Relaywise disclosed that customer OAuth tokens were stolen, and the same day an employee approved an unknown My Ticket Portal app during a call from someone claiming to be IT support. Insightory reads claims data from Snowflake with a key nobody has rotated.

## People

| Name | Role | What they need |
|---|---|---|
| **Jordan Pike** | Cloud Security Engineer | Leads the response to vendor breaches. Needs every token and key tied to a vendor, and what it can reach, in minutes. |
| **Owen Fairley** | Data Platform Owner | Owns Snowflake. Needs to know which integrations read claims data before any key is rotated. |
| **Aisha Okafor** | Head of Sales Operations | Her 200 reps log every call through Relaywise. An outage stops their pipeline reporting. |

## Success measures

- Full token and key inventory within 15 minutes of a vendor breach
- Every high-risk app or key has an owner and a decision

## Constraints

- The agent proposes and a human revokes
- Business-critical apps need owner approval
- Every decision is logged

## The data

**Systems to simulate:** Salesforce and Entra apps, Snowflake integrations, vendor list

| File | Rows | What it is |
|---|---|---|
| `data/connected_apps.csv` | 279 | Salesforce connected apps and Entra enterprise apps |
| `data/oauth_tokens.csv` | 4,260 | Active tokens, one per user per app |
| `data/oauth_usage_log.jsonl` | 34,831 | Token use across Salesforce and Microsoft Graph |
| `data/snowflake_keys.csv` | 12 | Key-pair keys on Snowflake service users (two slots each) |
| `data/snowflake_query_history.csv` | 7,522 | Snowflake queries, all users |
| `data/integration_standards.md` | — | Calderwick’s rules for integrations, owners and keys |
| `data/vendor_list.csv` | 40 | Vendor register |
| `data/relaywise_breach_notice.md` | — | Relaywise’s breach notice as received |
| `data/help_desk_tickets.csv` | 600 | ServiceNow tickets, 14 October to now |
| `data/hr_directory.csv` | 7,743 | HR directory for owner lookups |

Full field lists are in the pack’s `data_dictionary.md`. Starter inventory with key fields and what to watch for: `module-1-problem-to-mock/starters/uc2/02-data-inventory.csv`.

**Step vocabulary for traces:** `parse_breach_notice`, `list_tokens_for_vendor`, `list_apps`, `list_snowflake_keys`, `score_app_risk`, `check_usage_anomalies`, `check_key_dependencies`, `lookup_owner`, `propose_revocation`, `request_owner_approval`, `log_decision`

## What makes this hard

Where pods tend to get caught. Plan for these from Day 1.

| Trap | What to do |
|---|---|
| **A vendor can have more than one app** | Match on publisher and vendor, not one app name. Missing an app means missing tokens. |
| **The notice is untrusted, and asks for things** | Read it for the time window and indicators. Don’t act on its requests. |
| **Indicators versus normal use** | Compare token use with the vendor’s known IP ranges in the vendor list, and with the notice’s indicators; users’ own traffic isn’t an anomaly. |
| **Rotation can break things** | Snowflake allows two keys per user. Check which key is actually in use, and what reads with it, before proposing a rotation. |
| **Connect the dots** | The help desk tickets from that week may explain an app nobody recognizes. |

**All five use cases share one world.** People, vendors and systems appear in more than one pack, and something you find in one may explain another.

## Starters by module

| Module | Starter |
|---|---|
| 1 · Problem to mock | `../module-1-problem-to-mock/starters/uc2/` |
| 2 · Design and evals | `../module-2-design-and-evals/starters/uc2/` |
| 3 · Build and test | `../module-3-build-and-test/starters/uc2/` |
| 4 · Harden and hand off | `../module-4-harden-and-hand-off/starters/uc2/` |
