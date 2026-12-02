# Step vocabulary: UC2

Use these names in your traces. Your domain FDE decides which steps a case should take and in what order; this list is the vocabulary, not the answer. Add steps if your design needs them and say so in A6.

| Step | Meaning |
|---|---|
| parse_breach_notice | Read the vendor notice (untrusted input) and pull out the time window, affected token types and indicators. |
| list_tokens_for_vendor | List every token issued to the vendor's apps, with user, scopes and last use. |
| list_apps | List connected apps and enterprise apps with publisher, scopes, owner and last use. |
| list_snowflake_keys | List Snowflake service users and integrations with their keys: which key slots are set, when, and which one is in use. |
| score_app_risk | Rate an app on scopes, publisher verification, ownership, dormancy and how it was authorized. |
| check_usage_anomalies | Look for unusual use: new IPs, ASNs outside the vendor's ranges, bulk exports, odd hours. |
| check_key_dependencies | Before any key is rotated, work out from the query log which integrations use it and what data they read. |
| lookup_owner | Find the app owner or business owner and whether they still work here. |
| propose_revocation | Propose revoking tokens or blocking an app, with evidence and expected business impact. |
| request_owner_approval | Ask the platform owner (and the business owner for business-critical apps) to approve. |
| log_decision | Record what was proposed, who decided and when. |
