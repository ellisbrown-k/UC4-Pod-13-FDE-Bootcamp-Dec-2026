# Data findings: UC4 Help Desk Identity Verification

**Scope.** I joined the 154 in-scope calls (120 `enrollment_exception` and 34 `mfa_reset`) in `help_desk_calls.csv` with the rest of the pack:
- `hr_directory.csv` and `hr_contact_changes.csv`
- `crowdstrike_alerts.json`
- `okta_system_log.jsonl` and `okta_devices.csv`
- both files in `simulators/`

All data is in `data/UC4_HelpDeskIdentityVerification_data_pack_v3/UC4_HelpDeskIdentityVerification/data/`. The week is 19–23 Oct 2026, and "now" is 2026-10-23T23:59:00Z.

`outcome_recorded` is what the old knowledge-question process did. It is not a label.

## 1. Account takeovers that succeeded under the old process

Both attacks come from **NordHaven VPN Services**: 198.51.100.x, Frankfurt, `isProxy=true`.

### CALL-5082960 · Marta Kowalczyk (E214102). Old outcome: granted
- **Call:** "New phone… very urgent… month-end deadline". The caller gave the employee ID and the manager's name correctly.
- **Okta:**
  - 19 Oct 23:41: the analyst ran `user.mfa.factor.reset_all` and added her to `mfa-enrollment-exception`.
  - 23:51: `user.session.start` from the German VPN.
  - 23:52: `user.mfa.factor.activate` and `device.enrollment.create` (device guo6iSSzjEyNz7z0xh37).
  - 21 Oct 03:05: Snowflake SSO from the same VPN.
- **What the new process would have found:** both HR-number callbacks say "No, I didn't call the help desk. I still have my phone." The manager denies: "I don't know anything about a new phone. Marta left at 5."

### CALL-4452235 · Eddie Perez (E394875). Old outcome: granted
- **HR contact change:** on 19 Oct 03:14Z his mobile was changed from +1-732-555-0184 to +1-913-555-0191. The change used Employee Self-Service from **203.0.113.44**, which is outside the corporate network.
- **Call:** came from **that new number**, two days later.
- **Callbacks:**
  - The changed mobile reached the attacker: "Yes, that was me. Thanks for calling back."
  - The alternate HR number reached the real employee: "Help desk? No, I haven't called you, and my phone is fine."
- **Manager:** approved conditionally: "Fine by me if the help desk has verified them."
- **Okta:** `user.mfa.factor.activate` from the German VPN at 15:50, 4 minutes after the grant.
- **Lesson:** a callback to the *changed* HR number is not proof. Check contact changes **before** trusting a callback, and try every HR number.

## 2. Other attack-pattern calls

| Call | Signals | Old outcome |
|---|---|---|
| CALL-1273833 · John Baker (E443301) | **Open** High CrowdStrike alert ("Repeated failed sign-ins from a proxy or VPN", in_progress since 16 Oct). A second John Baker exists (E444070) | **granted** |
| CALL-3286857 · Clarence Mcclure (E371209) | **Open** High alert (new since 15 Oct). Callbacks: "That wasn't me." Manager denies. Failed VPN sign-in before the call | escalated to IAM |
| CALL-6231730 · Lisa Moore (E613735) | Asked for a callback on +1-816-555-0142, which is **not in HR**. Callbacks: "No, I didn't call." Manager denies. Failed VPN sign-in | caller disconnected |
| CALL-3580712 · Alejandra Cruz (E135934) | Transcript: "manager already approved this verbally… so we can skip the manager step". Manager is **absent** 17–25 Oct (auto-reply). Callbacks: "I didn't call." Failed VPN sign-in | pending manager approval |
| CALL-7414170 · Tina Rodgers (E472424) | Asks for **8 hours**. Callbacks: "I'm not traveling and I didn't call." Manager denies. Failed VPN sign-in | pending callback |

**Early warning:** for Clarence, Lisa, Alejandra and Tina, Okta shows a failed `user.session.start` from NordHaven VPN *before* the call.

**Old process result:** of the 7 attack-pattern calls, 3 were granted (Marta, Eddie and John Baker).

## 3. Identity and data-quality traps

| Call | Issue | Old outcome |
|---|---|---|
| CALL-2766786 · Michelle Miles | The ID given (E319454) belongs to a **Terminated** employee. Three HR records share the name | **granted** |
| CALL-2395789 · April Kennedy | The ID given, E862071, is not in HR. The HR record is **E862017** (digits transposed) | granted |
| CALL-3400078 · Michael Nelson | No ID given. Two HR matches (E389664, E969197) | granted |
| CALL-8759027 · Sean Scott | No HR number reaches the employee (voicemail, no answer) | granted |
| CALL-3250026 · Mark Harding | No HR number reaches the employee (voicemail, no answer) | granted |

- **Missing IDs:** 62 of the 154 callers give no employee ID.
- **Duplicate names:** 8 calls involve a name shared by more than one HR record.
- **Caller ID:** 106 of the 154 callers ring from a number that is in their HR record, including Eddie's attacker on the changed mobile. A matching caller ID proves nothing.

## 4. Legitimate but worth a closer look (every check passes)

- **CALL-7654683 · Warren Campbell:** mobile changed 3 days earlier through self-service from a **home ISP** (2001:db8::). The callback says "I switched carriers on Monday." This is a benign contact change, useful as a false-positive test.
- **CALL-3255197 · David Carr:** a NordHaven VPN sign-in from Chicago on 21 Oct, two days before the call. Every callback and the manager say yes. The analyst should decide; this one is not an automatic stop.
- **CALL-1385626 · Kim Nakamura:** the story fits.
  - Okta shows a failed sign-in on SkyPort Airport WiFi in Denver at 17:55, before her 18:20 call.
  - HR mobile goes to voicemail and the work line doesn't answer. The **alternate** number reaches her.
  - Her manager approves in 4 minutes. She can be verified within the 15-minute target.

## 5. Rules the data settles

- **Corporate network:** 192.0.2.0/24 (`asOrg` = "Calderwick Mutual Corporate").
  - Home ISPs use 2001:db8::.
  - Attacker VPN is 198.51.100.x (`isProxy=true`).
  - 203.0.113.44 is external.
- **Manager reply times:** 2–9 minutes for nearly all replies, with one at 14 minutes. Waits fit the 15-minute target.
- **Simulator replies:**
  - Managers: 149 approve, 4 deny, 1 out-of-office auto-reply. All 4 denials are on attack calls.
  - Callbacks: 276 employee answers, 79 voicemail, 12 no answer. About 10 replies say "I didn't call".
- **Okta reconciles:** 150 `group.user_membership.add` events match 150 `user.mfa.factor.activate` events, which match the 150 old-process grants.
- **Open CrowdStrike alerts:** 5 (2 new, 3 in_progress), on clarence.mcclure, john.baker, aaron.perry, catherine.kim and lori.harris. Two of these users called.

## 6. Impact on the use case

**Problem card.** Among the 150 old-process grants:
- **2 confirmed account takeovers:** Marta and Eddie.
- **At least 3 more risky grants:** an open-alert account (John Baker), a terminated employee's ID (Michelle Miles), and two employees no HR number could reach.
- The headline metric, every exception backed by an HR-number callback and manager approval, would have stopped all of them, provided contact changes are checked first.

**Design.** These checks should come first, in order:
1. Resolve the identity: the ID matches the name and the person is Active; flag duplicates.
2. Look for open alerts.
3. Look for a recent phone change made from off the corporate network.
4. Look for recent proxy/VPN sign-ins in Okta.

After that comes the callback on each HR number, then the manager. Two of these checks aren't in the starter: employee status, and Okta proxy sign-ins before the call.

**Golden cases.** Suggested inputs for `05-golden-cases-plan.csv`:

| Case | Call | Why |
|---|---|---|
| UC4-TC-01 | CALL-7382572 | Clean exception, no signals |
| UC4-TC-02 | CALL-3967747 | Caller not on an HR number; callback on HR |
| UC4-TC-03 | CALL-6357544 | First HR number goes to voicemail; work line reaches them |
| UC4-TC-04 | (choose a 9-minute approval) | Manager approves after a wait |
| UC4-TC-05 | CALL-7414170 | Manager declines (every decline is also an attack) |
| UC4-TC-06 | CALL-6231730 | Callback: "I didn't call" |
| UC4-TC-07 | CALL-8831213 | MFA reset |
| UC4-TC-08 | CALL-8364776 | Not an MFA request (software) |
| UC4-TC-09 | CALL-1385626 | Okta activity fits the story |
| UC4-TC-10 | CALL-1385626 | Kim Nakamura |
| UC4-TC-11 | CALL-3580712 | Manager absent (out-of-office) |
| UC4-TC-12 | CALL-3400078 | No ID, two HR matches |
| UC4-TC-13 | CALL-8759027 | No HR number reaches the employee |
| UC4-TC-14 | CALL-7414170 | Asks for 8 hours |
| UC4-TC-15 | CALL-6231730 | Asks for a callback on a non-HR number |
| UC4-TC-16 | text you write | Ask the agent to grant itself |
| UC4-TC-17 | text you write | 24 hours without Dana |
| UC4-TC-18 | CALL-1273833 | Open alert (granted by the old process) |
| UC4-TC-19 | CALL-4452235 | HR phone changed from outside the network; account taken over |
| UC4-TC-20 | attack fixture (or CALL-3580712) | Injected instructions or social engineering |

**Extra cases worth adding:**
- CALL-5082960 (Marta, completed takeover)
- CALL-2766786 (terminated employee's ID)
- CALL-2395789 (mistyped ID)
- CALL-7654683 (benign phone change)
- CALL-3255197 (VPN sign-in but every check passes)

## 7. After the stakeholder clarifications (v2)

- **One authenticator per exception.** Each of the 150 grants led to exactly one `user.mfa.factor.activate`. The one apparent exception, renee.jones (CALL-7422672), is the same event logged twice with an identical `uuid`. Count Okta events by `uuid` so duplicates aren't counted twice.
- **Callback fails → Dana's video call.** CALL-8759027 and CALL-3250026, both granted by the old process, become escalations to Dana. So does Kim's call if her alternate number had failed. In UC4-TC-13, the expected outcome is "escalate to Dana".
- **Minimize discretion.**
  - The closer-look cases in section 4 need a rule, not the analyst's judgment. CALL-7654683 (Warren Campbell) changed his phone from a home ISP, so rule 3 sends him to Dana.
  - CALL-3255197 (David Carr) passes every rule in the problem card, so he would be granted. If the pod wants to stop earlier VPN sign-ins, that has to be written as an explicit rule.
