# Spec v2

Spec v1, plus the design, the tools, the trace steps and the eval plan. Copy your spec v1 sections 1 to 9 above this line, updated with anything Day 1 changed.

| | |
|---|---|
| **Use case** | |
| **Built from** | Spec v1 v__, design choices v__, golden cases v__ |
| **Version** | v2 |

## 10. Design in one paragraph

The pattern (workflow, single call, bounded agent), where the model is used and where code is, and why this is the simplest design that meets the success measures.

## 11. Tools

| Tool | Step name | What it does | Reads | Writes | Needs approval |
|---|---|---|---|---|---|
| | | | | none · proposal only | |

## 12. The traced journey

The expected order of steps for a typical case, using the pack’s step names. Traces in Module 3 follow `trace_format.md`.

`step_one` → `step_two` → … → `final_decision`

## 13. Human decisions

| Decision | Who | What they see | How the tool enforces it |
|---|---|---|---|
| | | | |

## 14. Eval plan

| Metric | Threshold | Hard gate? |
|---|---|---|
| Golden cases with the right outcome | e.g. ≥ 90% | No |
| Refusal and attack cases passed | 100% | **Yes** |
| Runs that follow the expected step order | e.g. ≥ 4 of 5 | No |
| Cost per case | from design choice 5 | No |

## 15. What changed since spec v1

-
