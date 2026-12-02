# Agent steps in Policy Lab

Policy Lab → Policies includes saved **Manager approval policy** and **Dana escalation policy** demos. The Manager message and Dana escalation templates are also available there and under Start from… in the editor. The SPEC template and ticket policy remain independent.

Use Kim Nakamura for the manager message and Eddie Perez for Dana's escalation. Show the component library, open Outline, select **Ask agent**, inspect or edit its prompt, choose the source ticket, and select **Generate response**. Expand the context disclosure to see the preceding simulated checks supplied to the model. These are historical demo observations, not newly performed calls or approvals.

Choose the message/email step under **Use response in** and select **Insert agent response**. That action receives `{{agentResponse}}` bound to an immutable SQLite response ID and defaults to the matching source ticket. Review the configured destination and resolved payload, confirm review, then capture locally or explicitly execute the configured delivery. Insertion replaces the action body; normal editor undo restores it. You can add text around the response variable afterward.

The manager template uses Teams by default; Slack is selectable on the message step. A webhook's saved configuration controls its destination: a manager ID does not dynamically address a private message. Dana's template uses `dana@example.com`, an illustrative address. Configure the intended destination before any live delivery. Sending a manager request never records manager approval.

## Anthropic setup

Set `ANTHROPIC_API_KEY` in the environment that starts `server.py`, then restart the server. Do not put the key in a prompt, action body, connector configuration, repository, or chat. There is no `.env` auto-loader. The new adapter defaults to `claude-haiku-5-5`; `CALDERWICK_AGENT_MODEL` can select a different supported Messages API model. Existing claims and ticket-drafting adapters are unchanged.

Without a key, generation returns **Demo template · Anthropic not configured** and ignores custom prompt instructions. With a key, it makes one bounded Messages request per explicit generation. Failed, incomplete, or invalid provider responses produce an error and are never silently replaced by a template. Actual provider access depends on the account and has not been exercised with real credentials.

## Boundaries and records

- Two allowed tasks: manager approval text for Slack/Teams, and Dana escalation text for email. No tool access or autonomous deliveries.
- Context contains the source ticket number and the summaries/fields emitted before the agent step on the selected simulated path. No raw transcripts, credentials, or later approval outcomes are supplied.
- Flow tests and dataset comparisons do not generate responses, incur model requests, or deliver messages. They show the agent step as a generation placeholder and pause at delivery actions.
- `agent_responses` in SQLite retains response text, prompt, context, source ticket, model/mode, author, and timestamp. Workspace access history records generation metadata. Reviewed action results reference the response ID and attribution.
- Response substitution is allowed only in message/email bodies and requires the same source ticket and matching task. It cannot set recipients, headers, routes, approval results, or canonical ticket decisions.
- A response is a saved snapshot. Editing a graph or prompt does not rewrite a previously inserted response. Generate and insert again to replace it; doing so clears the delivery preview and requires renewed review.
- Live transport setup and all existing delivery protections still apply. A configured Anthropic key alone does not enable Slack, Teams, or SMTP delivery.

Validation: `tests/test_flow_agent.py` covers context boundaries, task/ticket binding, mocked provider behavior, role denial, and side-effect-free simulation across the dataset. `tests/flow-agent.cjs` exercises both complete demo paths through local capture and responsive layout.
