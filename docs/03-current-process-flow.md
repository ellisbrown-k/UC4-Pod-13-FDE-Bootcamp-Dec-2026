# Current process: help desk MFA reset and enrollment exception (as-is)

This shows how the process works **today**, before any change. Sources:
- **Stakeholders** `[from stakeholder]`: the callback is an existing process using the HR contact number. A failed callback goes to Dana, who does a video call with the user and their manager. An exception allows one authenticator for one hour.
- **The brief** `[from brief]`: knowledge questions, about 10 minutes per call.
- **The data** `[from data]`: `help_desk_calls.csv`, `servicenow_tickets.csv` and `okta_system_log.jsonl` for 19–23 Oct 2026.

Steps marked `[assumed]` have no source yet and need confirming with Luis or Dana.

## Flowchart

```mermaid
flowchart TD
    A([Employee calls the help desk<br/>caller ID not verified]) --> B{Request type?}

    B -- "Password, software, hardware,<br/>VPN, access, other<br/>(650 calls)" --> Z[Standard ServiceNow ticket<br/>out of scope]
    B -- "MFA reset or enrollment exception<br/>(154 calls: 34 + 120)" --> C[Analyst asks knowledge questions<br/>name, employee ID, manager, office]

    C --> D{Answers correct?}
    D -- "No [assumed]" --> X1[Deny request]
    D -- Yes --> E[Analyst calls back on a number<br/>from the HR record<br/>hr_directory.csv]

    E --> F{Employee reached<br/>and confirms the request?}
    F -- Yes --> G[Analyst grants enrollment exception<br/>adds user to mfa-enrollment-exception group<br/>MFA reset: also resets all factors]
    F -- "No / no answer" --> H[Escalate to Dana Whitfield, IAM]

    H --> I[Dana runs a video call<br/>with the user and their manager]
    I --> J{Identity verified?}
    J -- "Yes [assumed]" --> G
    J -- "No [assumed]" --> X2[Deny request]

    G --> K[User enrolls ONE new authenticator<br/>Okta Verify, within 1 hour]
    K --> L[Exception expires after 60 min<br/>user removed from group]
    L --> M([Analyst resolves the ServiceNow ticket])
    X1 --> M
    X2 --> M

    classDef gap fill:#fde2e1,stroke:#c0392b,color:#000;
    classDef assumed fill:#fff4d6,stroke:#b7950b,color:#000;
    class C,E,L gap;
    class X1,X2 assumed;
```

Node colors: red = a weak point (see the gaps below), yellow = a step that has not been confirmed.

## What the data shows actually happened (154 in-scope calls)

| Recorded outcome (`outcome_recorded`) | Calls | Where it sits on the chart |
|---|---|---|
| granted after knowledge questions | 150 | C → G. The ticket doesn't mention a callback |
| escalated to IAM | 1 (CALL-3286857) | → H (Dana) |
| pending manager approval | 1 (CALL-3580712) | A manager step that isn't on the documented process |
| pending - caller to call back | 1 (CALL-7414170) | Stuck before E |
| caller disconnected | 1 (CALL-6231730) | Left at E after being told only the HR number would be called |

- **Okta confirms the grants.** It has 150 `group.user_membership.add` events to `mfa-enrollment-exception` and 150 `user.mfa.factor.activate` events, so each grant led to one enrollment.
- **Only one MFA reset ran in Okta.** There is a single `user.mfa.factor.reset_all`, on CALL-5082960.

## Gaps in the current process

| # | Where | Gap | Evidence |
|---|---|---|---|
| 1 | C | Knowledge answers are on LinkedIn, but they still lead straight to a grant | 150 of 154 tickets say "granted after knowledge questions" `[from data]` |
| 2 | E | No record shows that a callback was made, which number was called, or who answered | ServiceNow `close_notes` hold only the outcome `[from data]` |
| 3 | E | The HR number itself may have been changed by the attacker. Nothing checks recent contact changes | CALL-4452235: mobile changed from an outside IP 2 days earlier; account taken over `[from data]` |
| 4 | Before G | No check for open CrowdStrike alerts | CALL-1273833 was granted with an open High alert `[from data]` |
| 5 | Before G | No check that the employee is Active or that the ID matches the name | CALL-2766786 was granted using a terminated employee's ID `[from data]` |
| 6 | Before G | Manager approval isn't part of the documented process; it appears once | One "pending manager approval" `[from data]` |
| 7 | E → G | Grants still happened when no HR number reached the employee, instead of going to Dana | CALL-8759027 and CALL-3250026 `[from data]` |
| 8 | L | Expiry after one hour isn't visible: the Okta log has no group-removal events | No `group.user_membership.remove` in the log `[from data]` |
| 9 | Throughout | The analyst decides when to escalate. No fixed rules | Stakeholder goal: minimize discretion `[from stakeholder]` |

## To confirm with stakeholders

- Do analysts deny when knowledge answers are wrong, or move on to the callback anyway?
- What happens when Dana's video call fails: deny, CrowdStrike, or both?
- Is manager approval ever asked for today, and by whom?
- How is the 60-minute expiry enforced: an Okta group rule, or manual removal?
