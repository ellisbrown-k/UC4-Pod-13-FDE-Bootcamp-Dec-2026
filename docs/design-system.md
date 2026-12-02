# Calderwick UI and interaction system

This is the implementation baseline for growing the service desk application. The goal is a readable operational workspace: users should be able to identify the current ticket or flow, who owns the next action, and whether their work is saved without interpreting decorative UI.

## Current dark theme and interaction density

The December 1 refinement uses neutral surfaces and limited semantic color. Carbon's [color guidance](https://www.carbondesignsystem.com/building-blocks/foundations/color/overview) supports neutral gray layering and restrained action colors; Atlassian's [elevation guidance](https://atlassian.design/foundations/elevation) supports lighter elevated dark surfaces. Carbon's [data table guidance](https://www.carbondesignsystem.com/building-blocks/core/components/data-table/guidelines) informs consistent compact rows and progressive disclosure. This implementation adapts those principles to the existing app rather than importing another component framework.

Canvas #161616; panels #1f1f1f; raised surfaces #262626; hover #333333; subtle border #383838; main text #f4f4f4; secondary #c6c6c6; metadata #a8a8a8; action #0f62fe; link/focus/unread #78a9ff. Green, amber, and red indicate real verification states. Use 4–6px radii, 100ms color feedback, 32px desktop controls, and larger coarse-pointer targets. Honor reduced motion. Avoid gradients, large colored panels, unnecessary icon containers, decorative status dots, and large success banners.

`frontend/enterprise-polish.css` is the final theme/density layer after `ticket-policy.css`. Metadata uses 11px where practical; primary content uses 13px or larger. Tightening spacing must not remove source evidence or obscure the required analyst decision. Personal unread state is backed by SQLite ticket versions; its indicator includes accessible text. Dataset comparison is lazy and cached, while cached ticket navigation updates immediately.

## Information architecture

Keep the main destinations stable:

| Destination | User question | Primary working pattern |
|---|---|---|
| Tickets | What needs my attention, and what do I do next? | Queue → selected ticket → evidence and decision |
| Policy lab | How should verification work? | Flow design, rule comparison, confidence governance |
| Connectors | Which systems can this workspace read from or act through? | Catalog → saved connection → operations, configuration, and usage |
| Audit Log | What happened, with which evidence and actor? | Filters → records → receipt |
| Performance Center | Where are we meeting or missing our targets? | Role scope → measures → contributing tickets |
| People & access | Who can do what, and in which group? | Directory → identity → membership and permissions |

New capabilities belong inside one of these workspaces unless they introduce a distinct recurring job. Do not add a top-level destination for every feature. Role defaults change the starting scope and available actions; labels and navigation remain recognizable when switching accounts.

Policy Lab separates **Policies**, **Rule comparison**, and **Confidence framework**. Policies opens the saved-design list and flow editor. They answer different questions and have different consequences. A draft graph is not an active ticket policy; an evidence score is not a decision or a calibrated probability.

## Service desk shell and ticket workspace

The desktop shell groups navigation into Workspace (Tickets and Performance Center), Configuration (Policy lab and Connectors), and Governance (Audit Log and People & access). The sidebar is 208 px wide, with a 72 px collapsed rail. Collapse preference is retained in `localStorage` under `calderwick.navigation-collapsed`; storage failure does not prevent navigation. Between 1001 and 1349 px the rail is automatic. At 1000 px and below navigation becomes a horizontally scrollable row. Demo identity switching stays available in the sidebar or the mobile navigation strip.

The header's **Search workspace** control and `/` shortcut open a native modal with keyboard navigation, result counts, empty-state recovery, and focus restoration. Search covers workspace destinations and all source tickets by name, ticket/call ID, or employee ID; it shows the first 20 matching tickets. The shortcut does not intercept typing or the flow editor's focus mode. The flow editor retains Ctrl/Command+K for adding components.

Tickets opens a full-width compact table with unread dots, ticket ID, subject/requester, assignee, workspace status, priority, created time, and SLA. Column headings sort, the ID is a native link, and clicking elsewhere on a row opens that ticket. Search covers subject and assignee as well as source identifiers within the selected Featured, Mine, group, or All scope. Filters retain verification state and confidence order. Browse queues show 30 tickets per page. **Back to queue** preserves filters, ordering, page, and table scroll, then restores focus to the ticket link. The `?ticket=CALL-…` URL supports direct links and browser back/forward. Merely listing tickets neither starts verification nor marks them read.

Dates use Eastern Time. SLA remains the source-created time plus ten minutes, measured against source resolution or the historical scenario clock. Workspace status and historical source SLA are separate facts. Unread dots include accessible text and clear only after opening the ticket. On small screens the table scrolls horizontally with a sticky ID column and retains all fields.

The ticket workspace groups source status, historical SLA, priority, and assignment in a single summary. **Last recorded** labels the persisted verification state separately from the current run. Caller context precedes the verification checks; extracted claims and original source records remain available below them. Section shortcuts navigate Checks, Source details, Decision (when stacked), Drafts, and Notes, and track scroll position. Read-only roles do not receive a drafting shortcut. Confidence appears with the decision panel. Failed evidence loads expose **Retry ticket**.

Ticket details and the queue are separate views at every width. Audit records switch to a labeled two-column card layout at 600 px and below, preserving decision disclosures and the native table's column headings for assistive technology. Policy search occupies the full available mobile width and provides clear-search and clear-filter recovery controls.

## Visual foundations

`frontend/console.css` owns base controls and semantic tokens. `frontend/ui.css` supplies shared control-size and typography tokens plus reusable interaction styling. `frontend/service-desk.css` owns the current neutral gray palette, application shell, cross-workspace rhythm, and ticket composition. Feature styles retain their internal behaviors and consume these foundations.

| Purpose | Convention |
|---|---|
| Background and panels | Neutral slate surfaces, one border per functional grouping |
| Main content | 13–14 px body text; 12 px control labels; 11 px secondary metadata |
| Page and panel hierarchy | One page title; short panel titles; labels above inputs |
| Primary action | One filled blue action in each working action group |
| Selection | Blue outline, underline, or surface, always accompanied by a selected state |
| Completed action / passed check | Green with explicit text or icon |
| Attention / unfinished work | Amber with a reason and a route to resolve it |
| Failure / blocking outcome | Red with an explanation and recovery action |
| Controls | 36 px standard height; 32 px compact toolbar controls; larger shared controls for coarse pointers |
| Spacing and shape | Existing 4 px spacing scale; 6 px control and 8 px panel radii |

The policy sequence uses readable cards and normal vertical scrolling. Expand outcomes, search the outline, collapse secondary panels, or enter Full screen to inspect a large policy. Do not scale text down to fit more steps.

## Shared interaction patterns

`ViewSwitcher` in `frontend/ui.jsx` provides native button groups with consistent selected states. Tab visits controls; Left/Right/Home/End move focus within a group; Enter or Space activates the focused choice. Keyboard navigation does not unexpectedly change workspaces merely by moving focus.

`ConfirmDialog` uses the native modal dialog, an accessible title, Escape to cancel, and focus restoration. Use it when replacing unfinished work. Routine reversible edits use undo rather than repeated confirmation dialogs.

Every asynchronous action needs a visible pending state, a clear success or failure result, and a viable next step. Old test results are cleared after graph changes. A save response acknowledges the exact document submitted; it cannot mark later edits as saved. Do not imply that browser-local recovery equals a shared server save.

## Workflow designer

Policy Lab → **Policies** opens a searchable list of saved designs with owner, latest version, update time, and step count. Users can create a blank policy, start from a template, continue a recovered working copy, or open a saved policy. Save policy updates an owned design; Save a copy creates another policy. Existing flow-draft records remain available through this view. Saving does not activate a policy. IAM leads and Governance can enable a validated saved revision; actual tickets use that immutable publication within SPEC guardrails. See `active-ticket-policies.md`.

The editor has a vertical column with a maximum card width of 640 px. Its default presentation follows one connected path; it does not assert an execution result. Four consecutive steps fit at a 1512×1050 desktop viewport. The library and inspector start collapsed, and policy execution settings use a disclosure. Full screen fills the application viewport while keeping save/test controls available; Escape exits and keyboard focus stays inside the editor. Browser chrome remains visible.

Every card states an owner and responsibility. Automated source/condition/record work is **System**. **Agent** and **Drafting assistant** cards have a subtle blue outline plus explicit text; templates and human review remain labeled. Human steps identify the help desk analyst, HR manager, named user, or group. Delivery actions identify the authorized operator and separate review requirement. `stepOwnership` in `frontend/flow-sequence-model.js` supplies the shared labels for cards, the outline, and inspector.

A step's expandable outcome list shows each output and immediate destination. Selecting a branch redraws the continuation vertically; shared destinations appear once per path. Reset path restores the default view, and Show tested path uses the recorded simulation trace. Navigation never changes graph connections, even while a connection is pending. Unknown destinations and cycles remain actionable. Unreachable components are listed under Unconnected steps.

**Steps** opens the optional left library with Components, searchable Outline, and Saved policies. Outline searches name, type, or owner, and filters issues. Selecting any step reveals a path containing it. **Step settings** or clicking a card opens the inspector for configuration. Source contracts, incoming branches, and action explanations remain progressive disclosures. Panels stack on narrow screens.

**+** between cards opens the component picker for the current branch. **+** beside an outcome starts connecting or inserting on that output. The inspector retains explicit Next step selectors, Open step navigation, and Insert component. Ctrl/Command+K opens quick add, Ctrl/Command+S saves, and document undo/redo uses Ctrl/Command+Z / Shift+Z outside inputs. Quick add uses a native modal, keyboard selection, Escape, and focus restoration. Read-only roles can browse all outcomes and inspect settings but cannot edit or send.

`frontend/flow-sequence.jsx`, `flow-sequence-model.js`, and final `flow-sequence.css` own the current presentation. Graph nodes and edges remain unchanged; stored coordinates are retained for compatibility and ignored for visual ordering. Branch browsing does not invalidate validation, simulation results, or agent context. Settings and connection edits do. The former freeform canvas/routing modules are not imported by the editor.

## Persistence and identity

The current graph, save baseline, selected step, and library visibility are retained in **sessionStorage per demo identity**. Returning from another page, reloading the same browser tab, or switching back to Luis restores Luis's working copy. Dana's copy is separate. This is convenience storage for the local demo, not a security boundary or a durable backup.

**Save policy** writes the shared, versioned policy to SQLite under the signed-in author. Opening another draft or template with unsaved changes offers Keep editing, Discard changes, or Save and open. A failed save leaves the working copy and dialog intact. If browser storage is unavailable, the UI says so and directs the user to Save policy. Closing the tab can lose changes that were never saved to the workspace.

Author permissions, stale-version conflicts, and active policy authority remain enforced on the server. Restoring a local graph grants no additional permissions. Other users' drafts can be inspected and copied but not overwritten by changing the displayed author.

## Growth decisions

Prefer improving an existing pattern before adding a new panel or permanent control. Put source payloads, implementation details, and historical context behind disclosures; keep decision-relevant values, owners, deadlines, and exceptions visible.

Before expanding beyond the current 45-component limit, evaluate real authoring sessions with representative analysts and governance users. Useful questions are whether they can find a step, explain a branch, recover from a mistake, and distinguish working changes from shared or active policy. These questions have browser coverage for the implemented interactions; they have not yet been validated through a formal user study or accessibility audit.

Connectors are a distinct recurring administrative job: configure once, reuse operations across workflows, and inspect delivery activity. The catalog uses consistent cards and a detail workspace instead of placing credentials and provider administration inside every flow node. Source adapters and action delivery state are explicit. Reviewed action execution is separated from side-effect-free flow tests. See `connectors-and-actions.md`.

Future reusable subflows, publication review, OAuth setup, and concurrent editing should preserve these same navigation, feedback, and ownership patterns. They are not implemented by this UI pass.

## Verification

Current browser coverage: `ticket-table.cjs` checks table fields, historical SLA boundaries, sorting/search, read state, preserved queue position, keyboard/deep links/history, and five widths. `policy-sequence.cjs` covers every template's path navigation, cycle handling, graph immutability, owner labels, agent outlines, four visible steps, full screen, insertion/undo, test traces, and responsive widths.

`flow-branches.cjs` checks branch output labels, navigation during a pending connection, inspector rewiring/undo, indirect agent routes, keyboard use, and read-only roles. `flow-ux.cjs`, `flow-refinement.cjs`, `vertical-policies.cjs`, and `policy-recovery.cjs` retain coverage for recovery, save races/conflicts, replacement, quick add, issue navigation, saved policies, and source disclosures. `active-policies.cjs` checks enabled-policy execution and post-check review through the revised queue. These local checks do not certify accessibility or live delivery.
