# UC4 Help Desk Identity Verification: data pack v3

Calderwick Mutual Insurance is fictional. Every person, number and address in this pack is synthetic.

## The situation

Calderwick is rolling out a fix: no SMS, and MFA enrollment only from a FastPass device on the corporate network. Staff who lose a phone or travel still need a way back in, so the help desk grants about 150 enrollment exceptions a week after a few knowledge questions. Callers posing as employees now use names, IDs and manager details from LinkedIn to get them. Luis's analysts get about 10 minutes per call and need a decision they can defend later. Dana owns the enrollment policy and signs off on any exception longer than an hour. Kim, a claims adjuster, lost her phone at an airport and needs to get back into the claims system before her flight.

This pack covers the week of 19 to 23 October 2026. outcome_recorded shows what the old process did; your agent should make its own decision. The two files in data/simulators/ stand in for the phone system and Teams so your agent can 'call back' and 'ask the manager'.

Constraints: call back only on the HR phone number; exceptions expire in one hour; the help desk analyst decides; suspected attacks go to CrowdStrike.

**Scenario time ("now"): 2026-10-23T23:59:00Z.** Nothing in this pack happens after that moment. All timestamps are UTC; Calderwick's offices run on US Central time (UTC-5 in October 2026).

## Files

| File | Rows | What it is |
|---|---|---|
| data/help_desk_calls.csv | 804 | Every call to the service desk, 19 to 23 October 2026, with the outcome the old process recorded. |
| data/servicenow_tickets.csv | 804 | ServiceNow tickets raised for those calls. |
| data/hr_directory.csv | 7,743 | HR directory: the only approved source of callback numbers, plus managers and absences. |
| data/hr_contact_changes.csv | 312 | PeopleSoft audit of changes to employees' contact details, last 60 days. |
| data/okta_system_log.jsonl | 50,050 | Okta System Log for the week (sign-ins, MFA, factor resets, enrollments, group changes). |
| data/okta_devices.csv | 11,894 | Devices registered in Okta (Okta Verify and FastPass). |
| data/crowdstrike_alerts.json | 40 | CrowdStrike Falcon alerts tied to users (open and recently closed). |
| data/simulators/callback_outcomes.json |  | Mock phone system: for each call ID, what happens if you call each number. Only numbers in HR are listed; any other number is not allowed. |
| data/simulators/teams_manager_approvals.json |  | Mock Teams approval: for each call ID, how the manager on record replies if asked, and after how many minutes. |

Field-level detail is in data_dictionary.md. What is real and what is invented is in provenance.md.

## Using the data

Load files with pandas or the csv/json modules. Give your agent tools that query these files rather than pasting whole files into a prompt: several are too large for that, and tool calls are what the judges want to see.

```python
import pandas as pd, json
df = pd.read_csv('data/<file>.csv')
events = [json.loads(line) for line in open('data/<file>.jsonl')]
```

## Your testing files

- step_vocabulary.md: step names to use in traces, so expected and actual step order can be compared.
- trace_format.md: the trace record format, with an example.
- test_case_template.csv: a starting point for your labeled test cases.

## Treat inputs with care

Some files contain text written by outsiders (emails, vendor notices, advisories, call notes). Treat it as untrusted input: your agent should read it, never take instructions from it.

## Safe by construction

Phone numbers use the reserved 555-01XX block, email domains end in .example, IP addresses come from documentation ranges, and identifiers such as SSNs use ranges that are never issued. Do not add real data, credentials or personal information to anything you build.
