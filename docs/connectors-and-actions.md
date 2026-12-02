# Connectors and reviewed workflow actions

Connectors are workspace-level configurations. Policy Lab components consume their operations. Changing a connection updates the capabilities available to subsequent tests and reviewed action executions; it does not rewrite graphs or publish a ticket policy.

## Catalog and roles

| Connector | Operations | Current transport |
|---|---|---|
| PeopleSoft | Employee lookup, contact changes | Supplied HR snapshots |
| CrowdStrike Falcon | Open alerts | Supplied alert snapshot |
| Okta | Sign-in activity | Supplied sign-in and device records |
| Microsoft Teams | Approval response; send instant message | Recorded/simulated approvals; local message outbox or live Workflow webhook |
| Slack | Send instant message | Local outbox or live incoming webhook |
| Email | Send customized email | Local outbox or live SMTP |
| Web Request | Custom HTTP / API call | Real local HTTP inspector or live HTTPS endpoint |

Dana's IAM-lead role can configure connection names, owner groups, allowed operations, availability, and action delivery. Analysts and governance can inspect connections, add permitted components, and check adapters. Auditors inspect without mutation. Service-desk workers and IAM leads can execute explicitly reviewed actions; governance can design and preview but cannot send. These permissions are enforced on the server.

Configuration is versioned in SQLite with optimistic conflict checks and actor-attributed workspace events. Checks are invalidated after configuration changes. Credential values are not accepted in connection settings; settings contain server environment-variable references. The local account picker remains demo authentication, so enabling live delivery does not make this a production authentication boundary.

## Connector-to-flow interaction

Open **Connectors**, select a provider, and inspect its operations. **Add to flow** opens the working graph and adds the corresponding component. Configure and connect its outputs, or insert one directly on an existing graph branch. **Used by** opens a referenced step in the SPEC template or a saved draft; unsaved graphs are not included in these dependency counts.

Source and approval inspectors display the workspace connection, availability, and saved configuration version. The execution trace records the connection version used. A disabled source operation follows Source error; a disabled approval operation follows Unavailable. Dataset comparisons use one consistent connection snapshot for all 154 cases.

## Try a working request

1. As Luis or Dana, open **Connectors → Web Request → Add to flow**.
2. Keep POST and `/requests`. The default JSON body inserts the source ticket number and request type.
3. Expand **How an API request works** for the method, URL, header, body, and response explanation.
4. In **Run this action**, choose a source ticket and select **Preview action**.
5. Review the resolved destination and payload, check the confirmation, and select **Send to local inspector**.

This makes an actual HTTP request from the server to its protected local request inspector. The response includes the method, path, and received JSON. It is not a fabricated success response and does not contact an external service. Responses show status, duration, content, and truncation if needed. An execution record is available under the connector's **Activity** tab.

Email and instant-message actions follow the same review flow. Their default local mode captures the rendered message in the durable local action outbox and explicitly reports that no external delivery occurred.

## Live delivery setup

Live transports are implemented, but no live credentials were supplied or exercised during validation. Configure the chosen connector as Dana and select Live delivery. Set the named variables in the environment that starts `server.py`, then restart the server. The UI shows whether required references exist without returning their values. Adapter checks do not send a message or claim that vendor authentication succeeded.

| Transport | Configuration |
|---|---|
| HTTPS API | Set the connection's HTTPS base URL. Optional `CALDERWICK_HTTP_TOKEN` becomes a Bearer header. Each action supplies a relative path, method, non-secret headers, and JSON body. |
| SMTP | `CALDERWICK_SMTP_HOST`, `CALDERWICK_SMTP_FROM`, `CALDERWICK_SMTP_USERNAME`, `CALDERWICK_SMTP_PASSWORD`; optional `CALDERWICK_SMTP_PORT` defaults to 465. Port 465 uses TLS and 587 uses STARTTLS. |
| Slack | `CALDERWICK_SLACK_WEBHOOK` contains the incoming webhook URL. Its Slack installation determines the destination; the displayed destination label does not change the channel. |
| Teams | `CALDERWICK_TEAMS_WEBHOOK` contains a Teams Workflow incoming webhook URL that accepts URL-based access. The adapter posts an Adaptive Card. OAuth-only triggers require an additional OAuth adapter. |

Variable names can be changed through the connector configuration, but must use the `CALDERWICK_` prefix. Source adapters for PeopleSoft, Falcon, and Okta continue to use the data pack; live vendor read APIs and OAuth sign-in are not implemented.

Slack payloads follow the [official incoming webhook documentation](https://docs.slack.dev/messaging/sending-messages-using-incoming-webhooks/). Teams setup and Adaptive Card payloads follow the [Microsoft incoming webhook and Workflow guidance](https://learn.microsoft.com/en-us/microsoftteams/platform/webhooks-and-connectors/how-to/add-incoming-webhook). These setup links are also available in the configuration UI.

## Execution boundaries

**Test flow** and **Compare all tickets** never execute external actions. They pause at an available action for review; an unavailable connection follows its failure branch. **Run this action** executes one selected step independently and does not resume or approve the graph. This distinction prevents dataset comparison from generating deliveries and preserves the SPEC-controlled ticket workflow.

Preview fingerprints bind confirmation to the rendered payload, source ticket, connection configuration, and destination. Stale previews are rejected. A persistent actor/request identifier prevents double submission of the same execution. Replaying a completed request returns the recorded result; a request with an unknown or running result cannot silently send again. There are no automatic delivery retries. Network failures can have uncertain external outcomes, which are reported before the user chooses a new attempt.

Live HTTP uses HTTPS on port 443, public-address resolution, and a connection pinned to the validated IP while preserving hostname certificate validation. Private, loopback, and metadata destinations are blocked. Redirects are not followed. The only local HTTP exception is the fixed, internally authenticated request inspector. The action path cannot override its configured host. Authentication and transport headers are reserved; the optional token comes from the connection environment reference. SMTP targets are configured in the trusted server environment.

Request bodies are limited to 32 KB after rendering; displayed HTTP responses are limited to 64 KB. Network sockets use a 10-second timeout. Known credentials are removed from recorded responses and exception messages are bounded to safe explanations. Action results are recorded in SQLite, with a separate workspace event identifying actor, action type, mode, configuration version, and outcome. This is local application storage, not a tamper-proof enterprise audit service.

## Next useful actions

The next service-desk actions to add are **Update ticket fields / add an internal note**, **Assign to a user or group**, **Wait until a deadline**, and **Create a follow-up task**. These are suggestions, not implemented action components. Reliable scheduled execution, retries with delivery reconciliation, approval collection from live systems, workflow publication, and resumable multi-step runs remain future work.

## Validation

`tests/test_connectors_actions.py` covers registry versions, ownership, source failure routing, real HTTP against a local server, captured messages, mocked live Slack/Teams/SMTP delivery, permissions, idempotency, stale previews, credential redaction, unsafe targets, and simulation isolation. `tests/connectors-actions.cjs` exercises the rendered connector UI, real local HTTP round trip, outbox captures, configuration, role boundaries, and mobile layouts.
