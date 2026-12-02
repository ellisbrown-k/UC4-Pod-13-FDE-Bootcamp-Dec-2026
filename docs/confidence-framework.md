# Verification confidence framework

Version: evidence-index-v1. This is an explicitly requested product extension to SPEC v2; the supplied SPEC.md is unchanged.

## Meaning and authority

The 0–100 **verification-confidence score** measures how much supporting identity evidence is available. Higher means stronger support. It is **not** a percentage probability of a legitimate request, a fraud classifier, a replacement for verification, or permission to grant an exception. A displayed 85 does not mean an 85% chance that the caller is legitimate.

The rules in SPEC v2 §2.1 and G4 remain authoritative. The fixed workflow, HR callback allowlist, manager approval, analyst confirmation, 60-minute limit, and single-authenticator limit continue to run independently. The scoring module is not imported by the decision engine. Score changes cannot change a disposition, reorder a check, or bypass a gate.

## Evidence and initial weights

The factor definitions are grounded in the cited spec requirements. **All numerical weights, score bands, and protective ceilings are product assumptions**, not numbers claimed to come from the spec or a fitted statistical model.

| Factor | Initial points | Evidence | Specification |
|---|---:|---|---|
| Active HR identity | 20 | A unique matching Active employee record | FR-3, R1 |
| No open security alerts | 20 | No new/in-progress alert on that account, at any severity | FR-4, R2 |
| Stable HR contact details | 15 | No off-corporate HR phone change in 30 days | FR-5, R3 |
| Sign-in context | 10 | A successful session-start or SSO event, with no proxy events in seven days | FR-6, R8 |
| Employee callback confirmation | 25 | A completed HR-number callback confirms the request | FR-7, R4–R5 |
| Manager approval | 10 | Active HR manager approves within 15 minutes and is not absent | FR-8, R6 |

For each factor, pass earns its configured points; fail, unknown, and pending earn zero. Missing evidence is displayed as unknown or pending, not fabricated as a failure or a successful check. The score is the minimum of the earned-point total and every applicable protective ceiling. Weights are whole numbers from 0 to 100 and must total 100.

Identity-dependent record checks earn no points until a matching active identity exists. No recent successful session-start or SSO event means unknown sign-in context; factor enrollment activity and failed attempts do not establish a successful sign-in. The fixed policy may still permit a grant after the other required checks. Caller claims, pressure cues, and claims of prior approval never earn positive verification points.

## Evidence timing

Queue source pre-checks read the supplied HR, alert, contact-change, and Okta data as of the call. This is passive prioritization; the analyst workflow must still perform its required checks. No future callback or manager simulator result earns points before that step has been performed. Queue scores based on completed runs use the persisted list of completed checks.

An in-progress ticket uses that session's observed checks. The callback and manager factors remain pending until their respective steps complete. The profile version and factor contributions are captured in the evidence receipt when the verification finishes. Queue scores may later be recalculated using a newly activated profile; the original receipt snapshot remains the record of that run.

Policy Lab offers two clearly labeled previews: source pre-check and completed simulation. The latter uses recorded simulator outcomes solely for comparison and performs no ticket action. Initial queue routing is seeded from the canonical dataset evaluation, and is separate from both live ticket verification and confidence scoring.

## Protective ceilings

These are conservative method guardrails mapped to spec conditions. The mapping is evidence-based; the numerical ceilings are assumptions. Governance can adjust weights but cannot edit these ceilings from the UI.

| Condition | Maximum confidence | Relevant rule |
|---|---:|---|
| Identity not verified | 15 | R1 |
| Open security alert | 10 | R2 |
| Off-corporate HR phone change | 25 | R3 |
| Employee denies request | 5 | R4 |
| No HR callback verifies request | 25 | R5 |
| Manager denies | 10 | R6 |
| Manager approval unavailable/invalid/late | 35 | R6 |
| Requested scope exceeds policy | 40 | R7 |
| Proxy activity | 45 | R8 |
| Required extraction/evidence failure | 0 | NFR-7 |
| Callback or manager verification incomplete/unsuccessful | 70 | FR-7, FR-8 |

Display bands: 0–24 High concern; 25–59 Limited evidence; 60–84 Supporting evidence; 85–100 Strong evidence. These labels describe evidence support, not fraud probabilities or new decision rules.

## Governance and audit

All signed-in roles can inspect published scores. IAM leads can preview alternative weights. The Governance Board role can activate a profile after entering a name and a rationale of at least 20 characters. Morgan Chen is the synthetic Governance Board demo account. Activation creates a new immutable version with weights, actor, rationale, and timestamp; optimistic version checks reject stale submissions. Profile changes also appear in workspace access history. Previous versions remain inspectable.

Preview impact reports show changed scores across all 154 in-scope tickets, higher/lower counts, and the largest changes. They explicitly report zero policy outcome changes because weights never enter the fixed decision engine. A profile may assign zero weight to a factor, but the corresponding verification rule and protective ceiling remain enforced.

## Validation and limits

Tests cover bounds, stage isolation, missing evidence, hostile/failing evidence, invalid weights, permission checks, version conflicts, and the independence of scoring from spec outcomes. The 20 golden and five additional decision cases validate routing behavior; they do not establish probabilistic calibration.

The dataset contains known attack-pattern examples and historical outcomes, not a representative, independently adjudicated legitimate/fraud label for every call. Historical grants and the spec's grant candidates must not be treated as ground-truth legitimate requests. A calibrated probability would require adjudicated labels, appropriate temporal holdouts, class-prevalence checks, reliability diagrams, Brier/log-loss evaluation, subgroup review, and monitoring after deployment. Calibration compares predicted probabilities with observed outcome frequencies; see the [scikit-learn probability calibration documentation](https://scikit-learn.org/stable/modules/calibration).

No live provider, production traffic, or external identity integration was used to validate this score. Its current purpose is transparent prioritization and governance discussion in the local demo.
