# Policy Lab flow builder

The flow builder is a requested extension to the local verification demo. It lets an authorized user create a connected workflow from editable components, test it against source evidence, and save named policies. Graph tests do not publish a ticket policy, grant an exception, or send messages. HTTP, email, and Slack/Teams components also offer a separate reviewed single-action execution through configured connections; see `connectors-and-actions.md`.

## Enable a ticket policy

The Enabled switch is available to IAM leads and Governance. One saved policy revision governs tickets. Saving a newer revision leaves the active publication unchanged until **Apply vN** is chosen. The December 1 and November 30 dated verification policies support post-check automated and staged operation respectively. Activation validates all paths against mandatory guards. External delivery/agent components and named-approval experiments cannot be enabled as ticket verification policies. See [active-ticket-policies.md](active-ticket-policies.md) for execution, audit, and rollback behavior.

## Build and inspect

Policy Lab opens in **Policies** for Luis and Dana, listing saved designs and templates. Morgan keeps the Confidence framework as the governance landing view and can open Policies from the same navigation. The previous parameter-based policy sandbox remains available as **Rule comparison**; the confidence-weighting controls remain separate.

The editor presents one connected path as a vertical column. Each card shows its type, purpose, owner, and responsibility. **System** identifies automated checks and records. **Agent** and **Drafting assistant** cards have a restrained blue outline; template previews remain explicitly labeled. Human steps name the analyst, manager, user, or group responsible. Source reads and callbacks retain their snapshot/simulator labels.

Expand a step's **outcomes** to see every output and its immediate destination, including missing connections. Select a destination to follow that branch in the same column. **Reset path** returns to the default presentation, and **Show tested path** follows the latest simulation. Branch browsing changes only the view: it never rewires a pending connection, changes execution, or invalidates test results. The path count makes clear that other branches exist. Shared destinations appear once on the displayed path; cycles are called out rather than rendered indefinitely.

**Steps** opens the component library and searchable Outline. The outline locates every component, including steps on another branch. **Step settings** opens the inspector; clicking a card also opens its settings. Both panels start closed. Unreachable components appear under **Unconnected steps**. The sequence uses normal scrolling and readable text without panning or zooming. Saved coordinates remain compatible with older documents but do not control the displayed order.

**Full screen** fills the application viewport and makes surrounding navigation inert. Escape or **Exit full screen** returns to the workspace. This is application full screen; browser chrome remains. On narrow screens, panels stack and selected settings scroll into view. Policy execution controls remain available under **Policy settings**.

Use the **+** between steps to insert on the displayed branch, or the **+** beside a specific outcome to connect or insert there. The inserted component inherits the previous destination on its outputs, which can then be changed individually. The inspector also exposes **Next steps**, **Open step**, and **Insert component**. Read-only users can navigate branches but cannot edit them.

Ctrl/Command+K opens quick add, Ctrl/Command+S saves, and Ctrl/Command+Z or Shift+Z undoes/redoes document edits outside text fields. Text inputs retain native undo. Adding a standalone component puts it under Unconnected steps until wired into the graph. Four consecutive steps fit in the normal 1512×1050 desktop workspace without scaling.

## Components and evidence

| Component | Operation and branch behavior | Reference |
|---|---|---|
| Ticket trigger | MFA reset and enrollment exception requests enter verification; other requests follow a separate branch | R0 |
| PeopleSoft employee lookup | Resolves the active HR identity; matched, unresolved, and source-error outputs | FR-3, R1 |
| CrowdStrike alerts | Reads all new/in-progress alerts for the matched employee; clear, alert, and source-error outputs | FR-4, R2 |
| PeopleSoft contact changes | Reads HR phone changes with an editable lookback and network filter | FR-5, R3 |
| Okta activity | Reads sign-in context with an editable lookback; exposes proxy count to a later condition | FR-6, R8 |
| Condition | Typed text, numeric, or boolean predicates; ALL/ANY matching; separate match, non-match, and missing-evidence branches | Product extension |
| HR callback | Uses HR mobile, alternate, then work, stopping on confirmation or denial; owner group is editable | FR-7, R4–R5 |
| Approval | Active HR manager from the recorded Teams data, or an explicitly selected workspace user/group with a test response | FR-8, R6; custom approvers are an extension |
| Draft message | Prepares an existing Teams, IAM, SOC, or close-notes template for human review | User-requested drafting extension |
| Web Request / API Call | Configurable method, path, headers, JSON body, resolved preview, and inspectable HTTP response | User-requested action extension |
| Send email / instant message | Customized email or Slack/Teams content with ticket variables and explicit reviewed execution | User-requested action extension |
| Route and finish | Proposes analyst exception review, IAM, SOC, or the standard IT queue | R0–R8 |

PeopleSoft labels map to the supplied HR directory/contact files. CrowdStrike and Okta labels map to their supplied source snapshots. They are **demo source adapters, not connected vendor APIs**. Source lookup inputs bind to the ticket's claim or resolved HR record; arbitrary URLs, credentials, code, and caller-supplied callback numbers cannot be configured.

The SPEC starter explicitly places the exception-limit and proxy decisions after callback and manager verification. Its graph matches all 154 canonical in-scope outcomes, including the early stops. Numerical limits and alternative branch routing in a custom draft are experiments; the supplied SPEC is unchanged.

## Test behavior

**Test flow** runs the connected graph for a selected source ticket. **Show tested path** displays the executed sequence with numbered test markers. The test panel shows the baseline SPEC disposition, experimental destination, each reached component, selected output, source summary, owner, and observed fields. Message nodes produce inspectable template previews without model calls.

Conditions can read only fields introduced by preceding components. Missing evidence follows the explicit error output instead of silently evaluating false. Downstream identity-dependent sources and callbacks cannot query an unresolved identity. Source-failure scenarios exercise the error branches without changing the source files.

The HR-manager approval uses the supplied manager identity, employment status, absence, response, and response delay. A named-user or group approval has no historical response by default, so execution pauses there. The tester can explicitly choose approved, denied, timed out, or unavailable. An inactive user or group with no active members remains unavailable. A custom approver cannot stand in for the mandatory HR-manager evidence in the exception guardrail comparison.

**Compare all tickets** evaluates all 154 source requests using their recorded responses and available source adapters; it does not apply the selected ticket's injected failure or custom test response. It reports changed destinations, waiting approvals, and unsafe exception candidates. A review route is flagged if the canonical SPEC would block it or required verification evidence was not successfully collected on that graph path. This comparison never feeds the live ticket decision engine.

## Drafts, roles, and limits

Flow drafts persist in the local SQLite workspace with author, latest document, incrementing version, and update time. All signed-in users can inspect workspace drafts. Roles with `policy:simulate` can build and test; the auditor role is read-only. Authors can update their own drafts with an optimistic version check. Editing another author's draft requires saving a copy. Save events are attributed in workspace history. This is a latest-version draft store, not an immutable history of every prior graph.

Incomplete connections can be saved, but malformed component settings are rejected. Tests require one trigger, reachable components, connected outputs, no cycles, and valid typed settings. Limits are 45 components, 180 connections, and eight predicates per condition. Runs execute at most 45 components. The graph simulator has no expression evaluator or delivery side effects. The separate enabled-policy runtime uses validated graphs to determine ticket outcomes and writes local decision records.

The saved **Identity review with IAM sign-off** example demonstrates an additional IAM group approval, a condition branch, and review-note drafting. Select a test response for the IAM sign-off to continue through it. Saved drafts are available in the Saved policies library.

Working copies are retained in browser sessionStorage separately for each demo identity. Navigating away, reloading the same tab, or switching back to an account restores that account's current flow. This recovery is local to the browser tab; only **Save policy** writes a shared workspace record. Before opening another template or draft, unsaved changes can be saved, explicitly discarded, or kept open. Browser-storage failures and save conflicts are shown without discarding the working copy. See `design-system.md` for interaction conventions and limitations.

Workspace connectors provide allowed operations, owners, configuration versions, checks, usage, and action activity. HTTP, SMTP, and webhook delivery are implemented for explicitly reviewed single actions; live transports require server environment configuration. Live production publishing, OAuth sign-in, real approval collection, and automatic external multi-step delivery remain outside this demo.
