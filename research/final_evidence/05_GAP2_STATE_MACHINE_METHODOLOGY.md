# GAP-2 State Machine Methodology

**Source:** `strix/core/decision_engine/engine.py` (`DecisionEngine`), `strix/core/decision_engine/schemas.py` (`CandidateState`, `VerificationState`, `Outcome`, `PivotActionType`, `PivotEvent`, `ActionCandidate`), `strix/core/gap_run.py` (`GapRun`).

- `DecisionEngine(pivot_threshold=2, authorized_targets=...)` enforces `pivot_threshold = max(1, pivot_threshold)`.
- `is_candidate_in_scope(cand)` validates candidate target/endpoint against `authorized_targets`.
- `GapRun` enforces strict candidate existence and pivot result validation (`_PIVOT_RESULTS`), preventing unexecuted decisions or self-pivots from inflating pivot counts.
