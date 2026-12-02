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

The full run writes to `runtime/spec-v2-evaluations/` (`runtime/` is gitignored, so these never land in Git on their own). For the presentation packet, the artifacts worth presenting are bundled alongside this file in [`golden-evals-evidence/`](golden-evals-evidence/):

- [`golden-cases-and-traces.zip`](golden-evals-evidence/golden-cases-and-traces.zip) — 179 per-run JSONL traces for all golden, extra, and attack-pattern cases
- [`summary.json`](golden-evals-evidence/summary.json) — the score table above, as emitted by the run
- [`05-golden-cases-plan.csv`](golden-evals-evidence/05-golden-cases-plan.csv) — the 20 golden cases with expected vs. actual outcome
- [`data-manifest.json`](golden-evals-evidence/data-manifest.json) — data pack stats this run was evaluated against (804 calls, 312 contact changes, 40 alerts, etc.)
- [`methodology.txt`](golden-evals-evidence/methodology.txt), [`policy.json`](golden-evals-evidence/policy.json) — the methodology note quoted above and the exact policy revision in force for this run

**Not bundled** (excluded deliberately, not silently): `evaluation.json` (793 KB) and `batch-evaluation.json` (629 KB), the full raw per-call dumps underlying `summary.json` and the CSV plan. They're reproducible on demand via `python run_evals.py --output runtime/spec-v2-evaluations` and weren't worth the size for a presentation packet — ask if you need them attached too.
