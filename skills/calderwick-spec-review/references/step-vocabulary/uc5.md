# Step vocabulary: UC5

Use these names in your traces. Your domain FDE decides which steps a case should take and in what order; this list is the vocabulary, not the answer. Add steps if your design needs them and say so in A6.

| Step | Meaning |
|---|---|
| lookup_user | Find the Salesforce user and the matching HR record. |
| resolve_effective_access | Combine profile, permission sets, role and sharing into what the user can actually do and see. |
| compare_to_peers | Compare the user's access with people in the same title, team or territory. |
| check_usage | Check the access and API logs for whether the user actually uses the access. |
| check_hr_status | Check employment status, title changes and manager in HR. |
| check_dependencies | Check whether a flow, report, portal page or integration relies on the access. |
| recommend_change | Propose a specific change (remove a permission set, change a profile, deactivate) with the reason. |
| request_manager_approval | Send the proposed change to the user's manager to approve or reject. |
| log_decision | Record the recommendation and the human decision. |
