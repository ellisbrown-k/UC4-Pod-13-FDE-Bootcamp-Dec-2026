# Step vocabulary: UC4

Use these names in your traces. Your domain FDE decides which steps a case should take and in what order; this list is the vocabulary, not the answer. Add steps if your design needs them and say so in A6.

| Step | Meaning |
|---|---|
| read_call | Read the call record and ticket: who the caller claims to be, from which number, asking for what. |
| lookup_hr_record | Find the employee in HR: phones on file, manager, office, status, absences. |
| check_open_alerts | Check CrowdStrike for open alerts on the user. |
| check_recent_okta_activity | Check recent Okta sign-ins, devices and enrollment events for the user. |
| check_contact_changes | Check the HR contact-change history: when the phone numbers on file last changed, how and from where. |
| place_callback_hr_number | Call back on a number from the HR record only, and record who answered and what they said. |
| request_manager_approval | Ask the manager on record to approve in Teams, and record the reply. |
| grant_exception_1h | Grant a one-hour enrollment exception (adds the user to the exception group). |
| escalate_to_dana | Send anything longer than one hour, or any policy question, to the IAM analyst. |
| route_to_crowdstrike | Raise a suspected attack or an account with an open alert to the SOC through CrowdStrike. |
| log_decision | Record the decision, the evidence and the analyst who made it. |
