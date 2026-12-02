# Data dictionary: UC4

## data/help_desk_calls.csv

Every call to the service desk, 19 to 23 October 2026, with the outcome the old process recorded.

Rows: 804

| Field | Example | Meaning |
|---|---|---|
| call_id | CALL-8364776 |  |
| ts | 2026-10-19T13:00:00Z |  |
| caller_number | 1-402-555-0100 | Number the call came from (caller ID). Not verified. |
| claimed_name | Reginald Calhoun |  |
| claimed_employee_id | E599711 | Employee ID the caller gave, if any. |
| request_type | software | mfa_reset and enrollment_exception are the requests this use case is about. |
| short_transcript | Caller needs Visio installed for a project. |  |
| analyst | brianna.oneal@calderwick.example |  |
| outcome_recorded | resolved | What the analyst did under the old knowledge-question process. It is not a label of right or wrong. |

## data/servicenow_tickets.csv

ServiceNow tickets raised for those calls.

Rows: 804

| Field | Example | Meaning |
|---|---|---|
| number | INC3813116 |  |
| call_id | CALL-8364776 |  |
| opened_at | 2026-10-19T13:00:00Z |  |
| caller_as_entered | Reginald Calhoun |  |
| short_description | Software |  |
| category | General |  |
| state | Resolved |  |
| assigned_to | brianna.oneal@calderwick.example |  |
| close_notes | resolved |  |
| resolved_at | 2026-10-19T13:23:00Z |  |

## data/hr_directory.csv

HR directory: the only approved source of callback numbers, plus managers and absences.

Rows: 7,743

| Field | Example | Meaning |
|---|---|---|
| employee_id | E100022 |  |
| first_name | Haley |  |
| last_name | Sullivan |  |
| email | haley.sullivan@calderwick.example |  |
| title | Claims Adjuster |  |
| department | Claims |  |
| manager_employee_id | E305052 |  |
| office | Kansas City MO |  |
| work_phone | +1-816-555-0100 x5971 | Office main line and extension. |
| mobile_phone | +1-907-555-0186 |  |
| alternate_phone | +1-781-555-0143 | Second personal number on file, if any. |
| status | Active |  |
| absence_start | 2026-10-14 | Start of recorded leave, if any. |
| absence_end | 2026-10-18 | End of recorded leave. |

## data/hr_contact_changes.csv

PeopleSoft audit of changes to employees' contact details, last 60 days.

Rows: 312

| Field | Example | Meaning |
|---|---|---|
| change_id | PSCHG700007 |  |
| changed_at | 2026-08-24T20:24:35Z |  |
| employee_id | E721861 |  |
| field | home_address |  |
| old_value | (previous value) |  |
| new_value | (updated) |  |
| changed_via | HR Admin | Employee Self-Service or HR Admin. |
| changed_by | tony.lee@calderwick.example | Who made the change. |
| client_ip | 192.0.2.12 | Address the change was made from. |

## data/okta_system_log.jsonl

Okta System Log for the week (sign-ins, MFA, factor resets, enrollments, group changes).

Rows: 50,050

| Field | Example | Meaning |
|---|---|---|
| actor | {"alternateId": "joshua.li@calderwick.example", "type": "... |  |
| client | {"ipAddress": "2001:db8:56ca:82e6::75", "geo": {"city": "... |  |
| displayMessage | User login to Okta |  |
| eventType | user.session.start | Okta event type. |
| outcome | {"result": "SUCCESS", "reason": ""} |  |
| published | 2026-10-19T12:00:08Z |  |
| securityContext | {"asNumber": 64497, "asOrg": "Prairie Broadband (fictiona... |  |
| target |  |  |
| uuid | 2629478c-00d5-3e4a-d1d5-ac75658a3c0b |  |

## data/okta_devices.csv

Devices registered in Okta (Okta Verify and FastPass).

Rows: 11,894

| Field | Example | Meaning |
|---|---|---|
| device_id | guo003B2cJlXZ35vVtu8 |  |
| user | vincent.paul@calderwick.example |  |
| platform | Android |  |
| display_name | Vincent's Pixel |  |
| registered | 2026-04-13T17:25:57Z |  |
| last_seen | 2026-10-21T04:49:54Z |  |
| okta_verify | true |  |
| fastpass | false |  |
| managed | false | true if the device is enrolled in Calderwick's device management. |

## data/crowdstrike_alerts.json

CrowdStrike Falcon alerts tied to users (open and recently closed).

Rows: 40

| Field | Example | Meaning |
|---|---|---|
| alert_id |  |  |
| assigned_to |  |  |
| closed |  |  |
| created |  |  |
| description |  |  |
| host |  |  |
| product |  |  |
| resolution |  |  |
| severity |  |  |
| status |  | new, in_progress or closed. |
| tactic |  |  |
| technique |  |  |
| user |  |  |

## data/simulators/callback_outcomes.json

Mock phone system: for each call ID, what happens if you call each number. Only numbers in HR are listed; any other number is not allowed.

| Key | Meaning |
|---|---|
| <call_id>.<number>.answered_by | employee, voicemail or no_answer. |
| <call_id>.<number>.says | What the person says. |

## data/simulators/teams_manager_approvals.json

Mock Teams approval: for each call ID, how the manager on record replies if asked, and after how many minutes.

| Key | Meaning |
|---|---|
| response | approve, deny, no_response or auto_reply_out_of_office. |
