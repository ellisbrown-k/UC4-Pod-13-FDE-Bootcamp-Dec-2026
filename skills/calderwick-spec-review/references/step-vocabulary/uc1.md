# Step vocabulary: UC1

Use these names in your traces. Your domain FDE decides which steps a case should take and in what order; this list is the vocabulary, not the answer. Add steps if your design needs them and say so in A6.

| Step | Meaning |
|---|---|
| load_control_library | Read the controls library and the approved lists. |
| select_controls | Pick the controls that can be tested from configuration exports. |
| pull_config_snapshot | Read a day's configuration export for the platform the control covers. |
| evaluate_control | Test the setting or population against the control and record pass or fail with evidence. |
| compare_to_prior_run | Compare with the previous day and last year's findings (new, still failing, fixed, regressed). |
| lookup_owner | Find the setting owner in ServiceNow. |
| draft_finding | Write the finding: control, exact setting, evidence, owner, recommended change. |
| submit_for_grc_review | Send findings to the GRC analyst to review before owners see them. |
