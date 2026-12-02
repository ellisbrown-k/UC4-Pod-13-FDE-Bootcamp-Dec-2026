# Trace format

Write one file per run: `traces/{run_id}.jsonl`, one JSON object per line.

| Field | Meaning |
|---|---|
| run_id | string |
| case_id | string |
| step_index | int |
| step | string |
| tool | string |
| args_summary | string |
| ts | ISO 8601 UTC |
| outcome | ok / error / skipped / needs_approval |

The last line of each run records the decision:

| Field | Meaning |
|---|---|
| step | final_decision |
| decision | string |
| human_decision | approved / edited / rejected / pending |

Example (illustrative only):

```json
{"run_id": "run-0001", "case_id": "TC-EXAMPLE", "step_index": 1, "step": "read_call", "tool": "your_tool_name", "args_summary": "short description of the arguments, no personal data", "ts": "2026-11-17T15:02:11Z", "outcome": "ok"}
{"run_id": "run-0001", "case_id": "TC-EXAMPLE", "step_index": 2, "step": "lookup_hr_record", "tool": "another_tool", "args_summary": "...", "ts": "2026-11-17T15:02:13Z", "outcome": "ok"}
{"run_id": "run-0001", "case_id": "TC-EXAMPLE", "step_index": 3, "step": "final_decision", "decision": "flag", "human_decision": "pending", "ts": "2026-11-17T15:02:20Z"}
```

To score step order, compare the list of `step` values in a run against the expected list for that case. Report how many runs followed the expected order (for example 4 of 5).
