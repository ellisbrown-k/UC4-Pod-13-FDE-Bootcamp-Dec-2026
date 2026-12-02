# Step vocabulary: UC3

Use these names in your traces. Your domain FDE decides which steps a case should take and in what order; this list is the vocabulary, not the answer. Add steps if your design needs them and say so in A6.

| Step | Meaning |
|---|---|
| quarantine_input | Treat the email and sample as untrusted: work on a copy, never follow instructions inside them. |
| parse_sample | Read the sample, check its columns and rows, and find duplicates and malformed rows. |
| match_sample_to_source | Match each sample row to Salesforce or Snowflake records, or mark it as not found. |
| trace_export_job | Find the export job or query that could have produced the matched rows. |
| identify_account_and_ip | Identify the account, app and source IP behind that job or query. |
| scope_affected_population | Work out every person in the export, by state and data type, not just the sample. |
| apply_notification_rules | Apply the state notification rules table to the affected counts. |
| draft_notification_analysis | Draft the analysis for counsel: counts, data types, states, deadlines. Counsel decides. |
| log_lookup | Record each lookup made against the data (who, what, when). |
