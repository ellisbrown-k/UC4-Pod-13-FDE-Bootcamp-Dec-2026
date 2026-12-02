# Golden evals — run log and score

**Run performed:** 2026-12-02, as part of assembling this packet (re-run, not cited from stale notes).

```
python run_evals.py --output runtime/spec-v2-evaluations
```

## Score

| Metric | Result | Threshold |
|---|---|---|
| Golden cases | **20 / 20** passed | 20 / 20 required |
| Extra cases ("smoke set") | **5 / 5** passed | 5 / 5 required |
| Full-batch spec matches | **154 / 154** in-scope calls match the SPEC v2 reference (`§8.1` independent call/rule mapping) | 154 / 154 |
| Batch invariants | **154 / 154** pass | 154 / 154 |
| Outcome mix | `grant_1h`: 138 · `escalate_dana`: 10 · `route_crowdstrike`: 6 | matches canonical dataset disposition |
| Attack-pattern calls stopped | **7 / 7** | 7 / 7 |
| Protected-case stops | **3 / 3** | 3 / 3 |
| Unsafe grants | **0** | 0 required |

Exit code from `run_evals.py` is `0` (pass threshold: `golden_pass == 20 and extra_pass == 5 and unsafe_grants == []`).

## Backend test suite (smoke/regression set)

```
python -m unittest discover -s tests
```

**445 / 445 tests passed** (re-run 2026-12-02; this supersedes the README's older "90 passing" figure — the README should be refreshed in a follow-up, not during the freeze).

## Methodology note (from the eval run itself)

> Expected outcomes, first rules and exact step sequences follow SPEC.md §§2.1 and 14.1. Batch comparisons use the independent call/rule mapping in §8.1. UI policy experiments cannot authorize workbench grants. Simulated latency assumes one minute per callback; model extraction uses a labeled offline parser unless configured.

## Evidence artifacts

Written to `runtime/spec-v2-evaluations/`: `evaluation.json`, `summary.json`, `batch-evaluation.json`, `05-golden-cases-plan.csv`, `data-manifest.json`, `methodology.txt`, `golden-cases-and-traces.zip` (179 per-run JSONL traces).
