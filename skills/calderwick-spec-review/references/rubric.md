# Spec review rubric

Score each criterion 1 to 4. Use the evidence in the spec only; when it isn’t there, score it as missing. The criteria line up with the Demo 1 and Demo 2 scorecards, so a strong review predicts a strong demo.

## Spec v1 (Module 1)

| # | Criterion | 1 · Not yet | 2 · Partly | 3 · Solid | 4 · Strong |
|---|---|---|---|---|---|
| 1 | **Goal and decision** | Describes a feature | Decision vague | Names the user and the decision that improves | Decision, user and target from the problem card, in one sentence |
| 2 | **Journey** | Missing | Steps without owners | Each step has who does it and a screen | Uses the pack’s step names; includes the human decision and the “can’t help” path |
| 3 | **What the AI does, and doesn’t** | Missing | One side only | Both sides listed | “Doesn’t” covers every constraint in the brief |
| 4 | **Data** | Not tied to the inventory | Some files | Files with availability and sensitivity | Handling rule for every sensitive or untrusted file; gaps have a plan |
| 5 | **Must-nevers** | Fewer than three | Vague or untestable | Three or more, each testable | Each maps to a constraint and could become a refusal or attack case |
| 6 | **Measures** | None | Unlabeled or unmeasurable | Labeled, with targets | Baseline from the data, target from the brief, method stated |
| 7 | **Open questions** | None | Listed without owners | Owned and dated | The riskiest assumptions are first |

## Spec v2 (Module 2): v1 criteria, plus

| # | Criterion | 1 · Not yet | 2 · Partly | 3 · Solid | 4 · Strong |
|---|---|---|---|---|---|
| 8 | **Design fit** | Agent by default | Pattern, weak reason | Simplest pattern with a clear reason | Says what would change it, backed by the data |
| 9 | **Code vs model** | Model counts or applies rules | Some logic left to the model | Counts, joins and rules in code | Model only for language or judgment, with fixed output schemas |
| 10 | **Tools** | Missing | Not mapped to steps | Each tool maps to a step name | Reads and writes stated; write tools propose only or need approval |
| 11 | **Control** | Approvals in the prompt | Some enforced | Every human decision enforced outside the prompt | Read-only by default; untrusted input handled by design |
| 12 | **Eval plan** | Missing | Metrics without thresholds | Thresholds; hard gates at 100% | Step-order metric and cost per case included |
| 13 | **Change log** | Missing | Vague | What changed since v1 | Why each change was made, with evidence |

## Verdict

| Total | Verdict |
|---|---|
| v1: 24 to 28 · v2: 45 to 52 | Ready |
| v1: 17 to 23 · v2: 32 to 44 | Ready with named fixes |
| Lower, or any FAIL from `check_spec.py` left unexplained | Rework before the demo |

Thresholds are `[assumed]`; coaches may adjust them.
